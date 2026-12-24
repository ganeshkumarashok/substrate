// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package objectstoreplugin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.ate.dev/substrate/internal/pluginsocket"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// rangeGetter is implemented by an objectstorage.ObjectStorage client that can
// serve a single byte range of an object without fetching the whole thing.
// It is a local, structural interface: this package depends on nothing in
// pkg/objectstorage beyond the ObjectStorage it already uses, and a client
// that happens to implement this method (the S3 and GCS clients do) is used
// through the type assertion in (*ReadServer).fetchRange. A client that does
// not implement it fails every ranged read closed with an Internal error,
// never a silent full download of the object.
type rangeGetter interface {
	GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error)
}

const (
	// maxRangeBytes bounds one Range request (spec 3.2: "Range length ≤ 16
	// MiB").
	maxRangeBytes = 16 << 20

	// readServerIdleTimeout keeps a connection open briefly between requests,
	// to amortize the TLS and HTTP/2 handshake over a restore's many reads,
	// but not past the point of tying up a slot indefinitely.
	readServerIdleTimeout = 60 * time.Second
	// requestTimeout bounds every phase of one request: reading the
	// header, reading the body (there is none, but the timer still bounds a
	// slow client), and the fetch-and-write below, all on this one deadline.
	// Kept a little above the client's own per-request timeout (spec 3.3:
	// 30s) so the client's timeout fires first in the normal case, and the
	// server's is the backstop against a client that never sets one.
	requestTimeout = 35 * time.Second
	// readServerMaxHeaderBytes is deliberately small: a request carries one
	// bearer token and one Range header, nothing else.
	readServerMaxHeaderBytes = 8 << 10
)

// Sentinel errors serveRange reports, mapped to HTTP status by statusFor.
var (
	errBackendUnsupported = errors.New("storage backend does not support ranged reads")
	errShortRead          = errors.New("storage backend returned fewer bytes than requested")
	errLongRead           = errors.New("storage backend returned more bytes than requested")
)

// ReadServer serves lazy-restore read sessions a NodePlugin opens, over a TLS
// 1.3 Unix socket (spec 3.2). Routes:
//
//	GET    /v1/sessions/{id}/objects/{name}  Range: bytes=a-b (single range, ≤ 16 MiB)
//	                                          Authorization: Bearer base64url(capability)
//	DELETE /v1/sessions/{id}                 Authorization: Bearer base64url(capability)
//
// Nothing this server reads from a request ever becomes a path, a URI or a
// credential: session id and object name are looked up in the plugin's
// session table, which alone knows the bucket and key behind them, so a
// request can never name storage directly (S5: "no paths or URIs from the
// caller"). Unknown session, expired session, bad capability and an object
// the session was not opened for all answer an identical 404 (S6), via
// notFound, so probing cannot tell them apart.
type ReadServer struct {
	plugin     *NodePlugin
	srv        *http.Server
	lis        net.Listener
	certSHA256 [32]byte
}

// NewReadServer returns a server for plugin's read sessions, listening on a
// fresh Unix socket at socketPath (pluginsocket.Listen: directory 0700,
// socket 0600, a stale socket or symlink at the path removed, never
// followed), and presenting cert, which GenerateReadServerCert returns. The
// caller generates one cert per plugin start and gives its digest to
// WithReadServer so OpenReadSession advertises the same one this server
// presents.
func NewReadServer(plugin *NodePlugin, socketPath string, cert tls.Certificate) (*ReadServer, error) {
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("read server certificate has no leaf")
	}
	certSHA256 := sha256.Sum256(cert.Certificate[0])
	lis, err := pluginsocket.Listen(socketPath)
	if err != nil {
		return nil, fmt.Errorf("while listening on the read socket: %w", err)
	}
	rs := &ReadServer{plugin: plugin, lis: lis, certSHA256: certSHA256}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sessions/{id}/objects/{name...}", rs.handleGet)
	mux.HandleFunc("DELETE /v1/sessions/{id}", rs.handleDelete)
	rs.srv = &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		},
		ReadHeaderTimeout: requestTimeout,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      requestTimeout,
		IdleTimeout:       readServerIdleTimeout,
		MaxHeaderBytes:    readServerMaxHeaderBytes,
		ErrorLog:          slogHTTPErrorLog(),
	}
	return rs, nil
}

// CertSHA256 returns the SHA-256 of the server's current leaf certificate
// (DER). OpenReadSession hands this to callers to pin.
func (rs *ReadServer) CertSHA256() [32]byte { return rs.certSHA256 }

// Addr returns the Unix socket path the server listens on.
func (rs *ReadServer) Addr() string { return rs.lis.Addr().String() }

// Serve runs the server until Shutdown stops it, like http.Server.Serve: it
// always returns a non-nil error, nil only in the sense that
// http.ErrServerClosed (a clean Shutdown) is reported as nil.
func (rs *ReadServer) Serve() error {
	err := rs.srv.ServeTLS(rs.lis, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the server, waiting for in-flight requests until
// ctx ends.
func (rs *ReadServer) Shutdown(ctx context.Context) error {
	return rs.srv.Shutdown(ctx)
}

// handleGet serves one ranged read.
func (rs *ReadServer) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := r.PathValue("name")
	capability, ok := bearerCapability(r.Header.Get("Authorization"))
	if !ok {
		notFound(w)
		return
	}
	off, n, err := parseRangeHeader(r.Header.Get("Range"))
	if err != nil {
		http.Error(w, "bad Range: "+err.Error(), http.StatusBadRequest)
		return
	}

	sess, release, err := rs.plugin.sessions.acquireRead(id, capability, name, n)
	switch {
	case errors.Is(err, errSessionNotFound):
		notFound(w)
		return
	case errors.Is(err, errSessionOverload):
		http.Error(w, "overloaded", http.StatusServiceUnavailable)
		return
	case errors.Is(err, errSessionBudget):
		http.Error(w, "read session byte budget exhausted", http.StatusForbidden)
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "Lazy-restore read session bookkeeping failed", slog.String("session", id), slog.Any("err", err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	succeeded := false
	defer func() { release(succeeded) }()

	fetchCtx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	buf, fetchErr := rs.fetchRange(fetchCtx, sess, name, off, n)
	if fetchErr != nil {
		logReadFailure(r.Context(), sess, name, fetchErr)
		writeBackendError(w, fetchErr)
		return
	}
	succeeded = true

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/*", off, off+n-1))
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusPartialContent)
	w.Write(buf)
}

// handleDelete closes one session, requiring the same capability a read
// would (S6: reachable by any worker pod on the node, so closing another
// session is a DoS a bystander must not be able to cause for free).
func (rs *ReadServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	capability, ok := bearerCapability(r.Header.Get("Authorization"))
	if !ok || !rs.plugin.sessions.closeWithCapability(id, capability) {
		notFound(w)
		return
	}
	slog.InfoContext(r.Context(), "Closed lazy-restore read session from the read socket", slog.String("session", id))
	w.WriteHeader(http.StatusNoContent)
}

// fetchRange reads exactly n bytes of object at off through sess's transfer,
// retrying and refreshing credentials the same way a snapshot transfer does
// (tr.do), and returns them or a sentinel/backend error. It never returns a
// short buffer: a backend that could not supply the whole range is an error,
// not a partial response (S3, S7).
func (rs *ReadServer) fetchRange(ctx context.Context, sess *session, object string, off, n int64) ([]byte, error) {
	key := sess.objectKeys[object]
	buf := make([]byte, n)
	err := sess.transfer.do(ctx, func(client objectstorage.ObjectStorage, _ *objectstorage.Uploader) error {
		rg, ok := client.(rangeGetter)
		if !ok {
			return errBackendUnsupported
		}
		rc, err := rg.GetObjectRange(ctx, sess.bucket, key, off, n)
		if err != nil {
			return err
		}
		defer rc.Close()
		read, err := io.ReadFull(rc, buf)
		if err != nil {
			return fmt.Errorf("%w: got %d of %d bytes: %v", errShortRead, read, n, err)
		}
		// A correct GetObjectRange returns exactly n bytes and then EOF. One
		// more readable byte means the backend ignored the range and would
		// silently hand out data beyond what the caller's capability and
		// budget were checked against.
		var extra [1]byte
		if m, _ := io.ReadFull(rc, extra[:]); m > 0 {
			return errLongRead
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return buf, nil
}

// notFound answers the one 404 every refusal in this server uses, so a
// client cannot distinguish an unknown session, an expired one, a bad
// capability or an object outside the session's grant (S6).
func notFound(w http.ResponseWriter) {
	http.Error(w, "not found", http.StatusNotFound)
}

// writeBackendError maps a fetchRange error to a response. It runs only
// after authorization already succeeded, so the status it answers with
// cannot be used to probe a session or capability; it only reports why a
// granted read failed.
func writeBackendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errShortRead), errors.Is(err, errLongRead):
		http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
	case errors.Is(err, objectstorage.ErrObjectNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// logReadFailure logs enough to debug a failed read without ever logging the
// capability, a token, or storage credentials (S8): the session id (an
// opaque, non-secret handle) and the object name, never the full snapshot URI
// or bucket key.
func logReadFailure(ctx context.Context, sess *session, object string, err error) {
	slog.WarnContext(ctx, "Lazy-restore read failed",
		slog.String("session", sess.id), slog.String("atespace", sess.atespace),
		slog.String("owner", sess.owner), slog.String("object", object), slog.Any("err", err))
}

// bearerCapability extracts the capability from an Authorization header of
// the form "Bearer <base64url>". It reports false for anything else,
// including an empty or malformed value, which the caller treats exactly like
// a capability that does not match any session (S6: no distinct response for
// a malformed header).
func bearerCapability(header string) ([]byte, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return nil, false
	}
	token := strings.TrimPrefix(header, prefix)
	if token == "" {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

// parseRangeHeader accepts exactly one form: "bytes=<start>-<end>" with
// 0 <= start <= end, decimal, no sign, no suffix range ("-500"), no
// open-ended range ("500-") and no second range after a comma. Anything else
// is rejected: the server never guesses what a caller meant by a Range header
// it does not recognize (S4, S7). The returned length is end-start+1, capped
// at maxRangeBytes.
func parseRangeHeader(header string) (off, n int64, err error) {
	const prefix = "bytes="
	if !strings.HasPrefix(header, prefix) {
		return 0, 0, fmt.Errorf("missing or unrecognized Range header")
	}
	spec := strings.TrimPrefix(header, prefix)
	if strings.Contains(spec, ",") {
		return 0, 0, fmt.Errorf("only a single range is accepted")
	}
	a, b, ok := strings.Cut(spec, "-")
	if !ok || a == "" || b == "" {
		return 0, 0, fmt.Errorf("range must be of the form bytes=<start>-<end>")
	}
	if strings.ContainsAny(a, "+ ") || strings.ContainsAny(b, "+ ") {
		return 0, 0, fmt.Errorf("range must be decimal, unsigned")
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("invalid range start %q", a)
	}
	end, err := strconv.ParseInt(b, 10, 64)
	if err != nil || end < start {
		return 0, 0, fmt.Errorf("invalid range end %q", b)
	}
	// end-start cannot overflow: both are valid non-negative int64 and
	// end >= start, but end-start+1 can still overflow if end is
	// math.MaxInt64; check before adding.
	length := end - start
	if length < 0 || length >= maxRangeBytes {
		return 0, 0, fmt.Errorf("range of %d bytes exceeds the %d byte limit", length+1, maxRangeBytes)
	}
	return start, length + 1, nil
}

// GenerateReadServerCert returns a fresh, in-memory ECDSA P-256 self-signed
// certificate for a read server and the SHA-256 of its DER leaf. Call it once
// per plugin start and pass the certificate to NewReadServer and the digest
// to WithReadServer, so the two agree on what a caller should pin. The
// certificate and its private key are never written to disk, and a fresh one
// should be generated on every restart (spec 3.2: "rotated on restart").
func GenerateReadServerCert() (tls.Certificate, [32]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, fmt.Errorf("generating key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, [32]byte{}, fmt.Errorf("generating serial number: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "objectstore-plugin read server"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, fmt.Errorf("creating certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256.Sum256(der), nil
}

// slogHTTPErrorLog adapts slog to the *log.Logger http.Server wants for its
// own diagnostics (a broken connection, a TLS handshake failure from a
// squatter or a probe, a panic in a handler): net/http's own messages there
// never carry request headers or bodies, so nothing secret reaches them (S8).
func slogHTTPErrorLog() *log.Logger {
	return log.New(slogLineWriter{}, "", 0)
}

// slogLineWriter forwards each Write (one log.Logger call) to slog at Warn.
type slogLineWriter struct{}

func (slogLineWriter) Write(p []byte) (int, error) {
	slog.Warn("objectstore-plugin read server", slog.String("msg", strings.TrimRight(string(p), "\n")))
	return len(p), nil
}
