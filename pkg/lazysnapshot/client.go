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

// Package lazysnapshot implements lazy restore's random-access reading of a
// snapshot's indexed objects (lazy-restore/impl/spec.md). This file is the
// client for the object-store plugin's read server
// (internal/objectstoreplugin/readserver.go): stdlib only, so it links into
// the ate-checkpointgofer binary (a nested, minimal Go module) without
// pulling in a cloud SDK or an HTTP/2 library.
package lazysnapshot

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	// requestTimeout bounds one HTTP round trip, staying under the read
	// server's 35 s backstop so a hung read cancels promptly.
	requestTimeout = 15 * time.Second

	// maxWireRangeBytes is the largest single Range request the plugin read
	// server accepts (internal/objectstoreplugin/readserver.go maxRangeBytes).
	// FetchRange splits larger requests (for example a >16 MiB index or an
	// incompressible 16 MiB frame with zstd header overhead) into wire ranges
	// at most this size.
	maxWireRangeBytes = 16 << 20

	// maxRetries bounds how many times FetchRange retries a 503 or a
	// transport error (a dial failure, a reset connection, a failed
	// handshake, including one from a pinned certificate mismatch), each
	// with jittered backoff. A persistent failure, such as a squatter at the
	// socket path, still exhausts its retries and returns an error: it is
	// never treated as success (S2, S7).
	maxRetries     = 3
	retryBaseDelay = 50 * time.Millisecond
	retryMaxDelay  = 2 * time.Second

	// maxErrorBodyBytes bounds how much of an unexpected response body
	// discard drains so a misbehaving server cannot tie up a connection.
	maxErrorBodyBytes = 4 << 10
)

// HTTPFetcher fetches byte ranges of one lazy-restore read session's objects
// from the object-store plugin's read server, over a Unix socket secured by
// pinned TLS 1.3 rather than certificate-chain validation: the server's
// certificate is self-signed and ephemeral (spec 3.2), generated fresh at
// every plugin start, so there is no chain to validate, only an identity
// (its SHA-256 digest) to pin. The capability is sent as a bearer token on
// every request and is never logged by this client.
type HTTPFetcher struct {
	client     *http.Client
	session    string
	authHeader string
}

// NewHTTPFetcher returns a fetcher for session on the read server listening
// at socket, pinning its leaf certificate to certSHA256 (the SHA-256 of its
// DER encoding, as OpenReadSessionResponse.server_cert_sha256 carries it).
// Every request dials socket directly over HTTP/2 (spec 3.3); nothing here
// resolves a hostname or trusts the system's certificate roots.
func NewHTTPFetcher(socket string, certSHA256 []byte, session string, capability []byte) *HTTPFetcher {
	pin := append([]byte(nil), certSHA256...)
	dialer := &net.Dialer{}
	tlsConfig := &tls.Config{
		// Chain validation is replaced entirely by VerifyConnection's pin
		// check below, which runs regardless of InsecureSkipVerify (see the
		// tls.Config.VerifyConnection doc): this is pinning, not a bypass.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("lazysnapshot: read server presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errors.New("lazysnapshot: read server certificate does not match the pinned digest")
			}
			return nil
		},
	}
	transport := &http.Transport{
		// A custom dialer disables net/http's automatic HTTP/2 upgrade
		// unless ForceAttemptHTTP2 is set; together with DialTLSContext
		// returning an already-negotiated *tls.Conn, this is what gets
		// HTTP/2 over a Unix socket from the standard library alone (spec
		// 3.3: "HTTP/2 over the Unix socket", "stdlib only").
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, fmt.Errorf("lazysnapshot: dialing %s: %w", socket, err)
			}
			tlsConn := tls.Client(conn, tlsConfig)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, fmt.Errorf("lazysnapshot: TLS handshake: %w", err)
			}
			return tlsConn, nil
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	return &HTTPFetcher{
		client:     &http.Client{Transport: transport, Timeout: requestTimeout},
		session:    session,
		authHeader: "Bearer " + base64.RawURLEncoding.EncodeToString(capability),
	}
}

// FetchRange reads exactly len(dst) bytes of object starting at off from the
// read server into dst, retrying a 503 (overloaded) or a transport error with
// bounded, jittered backoff. Any other failure — a bad status, a Content-Range
// or length that does not match what was asked for, a short or long read — is
// returned at once and dst must not be used: this client never hands back
// unverified or partial data (S3, S7).
func (f *HTTPFetcher) FetchRange(ctx context.Context, object string, off int64, dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	if off < 0 {
		return fmt.Errorf("lazysnapshot: negative offset %d", off)
	}
	if int64(len(dst))-1 > math.MaxInt64-off {
		return fmt.Errorf("lazysnapshot: range overflow at offset %d length %d", off, len(dst))
	}
	reqURL := f.objectURL(object)
	for done := 0; done < len(dst); {
		chunk := min(len(dst)-done, maxWireRangeBytes)
		chunkOff := off + int64(done)
		if err := f.fetchChunk(ctx, object, reqURL, chunkOff, dst[done:done+chunk]); err != nil {
			return err
		}
		done += chunk
	}
	return nil
}

func (f *HTTPFetcher) fetchChunk(ctx context.Context, object, reqURL string, off int64, dst []byte) error {
	end := off + int64(len(dst)) - 1
	rangeHeader := fmt.Sprintf("bytes=%d-%d", off, end)

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			if err := clientBackoff(ctx, attempt); err != nil {
				return err
			}
		}
		err := f.fetchOnce(ctx, reqURL, rangeHeader, off, end, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryable(err) {
			return err
		}
	}
	return fmt.Errorf("lazysnapshot: FetchRange(%s, off=%d, len=%d) failed after %d attempts: %w", object, off, len(dst), maxRetries+1, lastErr)
}

// fetchOnce is one HTTP round trip of FetchRange.
func (f *HTTPFetcher) fetchOnce(ctx context.Context, reqURL, rangeHeader string, off, end int64, dst []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("lazysnapshot: building request: %w", err)
	}
	req.Header.Set("Range", rangeHeader)
	req.Header.Set("Authorization", f.authHeader)
	resp, err := f.client.Do(req)
	if err != nil {
		return &retryableError{err}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusServiceUnavailable {
		discard(resp.Body)
		return &retryableError{fmt.Errorf("lazysnapshot: read server reports overloaded (503)")}
	}
	if resp.StatusCode != http.StatusPartialContent {
		discard(resp.Body)
		return fmt.Errorf("lazysnapshot: unexpected status %d for Range %s", resp.StatusCode, rangeHeader)
	}

	wantRangePrefix := fmt.Sprintf("bytes %d-%d/", off, end)
	if got := resp.Header.Get("Content-Range"); !strings.HasPrefix(got, wantRangePrefix) {
		discard(resp.Body)
		return fmt.Errorf("lazysnapshot: Content-Range %q does not match the requested range %s", got, rangeHeader)
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		n, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || n != int64(len(dst)) {
			discard(resp.Body)
			return fmt.Errorf("lazysnapshot: Content-Length %q does not match the requested %d bytes", cl, len(dst))
		}
	}

	read, err := io.ReadFull(resp.Body, dst)
	if err != nil {
		return fmt.Errorf("lazysnapshot: short read: got %d of %d bytes: %w", read, len(dst), err)
	}
	// A correct server sends exactly len(dst) bytes and then EOF; one more
	// readable byte means the response does not match what Content-Range and
	// Content-Length both promised.
	var extra [1]byte
	if m, _ := io.ReadFull(resp.Body, extra[:]); m > 0 {
		return fmt.Errorf("lazysnapshot: server returned more than the requested %d bytes", len(dst))
	}
	return nil
}

// Close ends the session on the read server (DELETE, spec 3.2/3.3) and
// releases the fetcher's idle connections. The session having already ended
// (a 404, the same uniform response an unknown or expired session gets) is
// not an error: Close reports whether ending the session failed, not whether
// it was necessary.
func (f *HTTPFetcher) Close() error {
	defer f.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, f.sessionURL(), nil)
	if err != nil {
		return fmt.Errorf("lazysnapshot: building DELETE request: %w", err)
	}
	req.Header.Set("Authorization", f.authHeader)
	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("lazysnapshot: closing session: %w", err)
	}
	defer resp.Body.Close()
	discard(resp.Body)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("lazysnapshot: DELETE session returned status %s", resp.Status)
	}
	return nil
}

// objectURL and sessionURL build the read server's fixed routes. The host is
// a placeholder: DialTLSContext ignores it and always dials the Unix socket,
// but a valid-looking URL keeps net/http's own parsing and logging sane.
func (f *HTTPFetcher) objectURL(object string) string {
	u := url.URL{Scheme: "https", Host: "lazysnapshot.invalid", Path: path.Join("/v1/sessions", f.session, "objects", object)}
	return u.String()
}

func (f *HTTPFetcher) sessionURL() string {
	u := url.URL{Scheme: "https", Host: "lazysnapshot.invalid", Path: path.Join("/v1/sessions", f.session)}
	return u.String()
}

// discard drains r so a reused connection's next request is not blocked
// behind an unread body.
func discard(r io.Reader) { _, _ = io.Copy(io.Discard, io.LimitReader(r, maxErrorBodyBytes)) }

// retryableError marks an error FetchRange may retry: a transport failure
// (dial, handshake, reset) or the server's own 503. Anything else — a bad
// status the server returned deliberately, a mismatched Content-Range, a
// short or long read — is not wrapped and is never retried, since retrying a
// response the server completed on purpose would not change its answer.
type retryableError struct{ err error }

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

func isRetryable(err error) bool {
	var re *retryableError
	return errors.As(err, &re)
}

// clientBackoff waits a jittered, exponentially growing delay before retry
// attempt (1-indexed), or returns ctx's error if it ends first.
func clientBackoff(ctx context.Context, attempt int) error {
	delay := retryBaseDelay << uint(attempt-1) //nolint:gosec // attempt is small and bounded by maxRetries
	if delay <= 0 || delay > retryMaxDelay {
		delay = retryMaxDelay
	}
	half := delay / 2
	jittered := half + time.Duration(rand.Int64N(int64(half+1)))
	t := time.NewTimer(jittered)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
