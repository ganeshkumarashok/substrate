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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// fakeRangeBackend is an objectstorage.ObjectStorage that also implements
// rangeGetter, standing in for unit A's S3/GCS clients (which this plugin
// package must not depend on directly). gate, when non-nil, blocks every
// GetObjectRange until it is closed, so tests can hold reads in flight to
// exercise the concurrency caps.
type fakeRangeBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
	gate    chan struct{}

	inFlight atomic.Int32
}

func newFakeRangeBackend() *fakeRangeBackend {
	return &fakeRangeBackend{objects: map[string][]byte{}}
}

func (b *fakeRangeBackend) put(bucket, object string, data []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[bucket+"/"+object] = data
}

func (b *fakeRangeBackend) GetObject(context.Context, string, string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("fakeRangeBackend.GetObject is not used by these tests")
}

func (b *fakeRangeBackend) PutObject(context.Context, string, string, io.Reader) error {
	return fmt.Errorf("fakeRangeBackend.PutObject is not used by these tests")
}

// GetObjectRange implements the local rangeGetter interface.
func (b *fakeRangeBackend) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	b.inFlight.Add(1)
	defer b.inFlight.Add(-1)
	if b.gate != nil {
		select {
		case <-b.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	b.mu.Lock()
	data, ok := b.objects[bucket+"/"+object]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s/%s", objectstorage.ErrObjectNotFound, bucket, object)
	}
	if off < 0 || off > int64(len(data)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	end := off + n
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return io.NopCloser(bytes.NewReader(data[off:end])), nil
}

// readServerHarness is a running NodePlugin + ReadServer pair over a real
// Unix socket, for end-to-end tests of the HTTP route, independent of how a
// session was opened (every test here opens one directly through
// OpenReadSession, the same call atelet makes).
type readServerHarness struct {
	plugin     *NodePlugin
	rs         *ReadServer
	backend    *fakeRangeBackend
	socketPath string
	certSHA256 [32]byte
}

func startReadServerHarness(t *testing.T, backend *fakeRangeBackend) *readServerHarness {
	t.Helper()
	cert, certSHA256, err := GenerateReadServerCert()
	if err != nil {
		t.Fatalf("GenerateReadServerCert: %v", err)
	}
	// Unix socket paths are length-limited; t.TempDir can exceed that on macOS.
	sockDir, err := os.MkdirTemp("", "readsrv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "read.sock")

	plugin, err := NewNodePlugin(backend, t.TempDir(), objectstorage.DefaultUploadMemory, WithReadServer(sockPath, certSHA256))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := NewReadServer(plugin, sockPath, cert)
	if err != nil {
		t.Fatal(err)
	}
	go rs.Serve()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rs.Shutdown(ctx)
	})
	return &readServerHarness{plugin: plugin, rs: rs, backend: backend, socketPath: sockPath, certSHA256: certSHA256}
}

// openSession opens a real session through OpenReadSession, the same gRPC
// call atelet makes, and returns the id and base64url-encoded capability for
// the Authorization header.
func (h *readServerHarness) openSession(t *testing.T, objects ...string) (id, bearer string) {
	t.Helper()
	resp, err := h.plugin.OpenReadSession(context.Background(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: objects, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	return resp.GetSessionId(), base64.RawURLEncoding.EncodeToString(resp.GetCapability())
}

// client returns an *http.Client that trusts only a server presenting
// certSHA256, dialed straight to the harness's Unix socket. pin, when given,
// overrides which certificate digest is pinned (for the "wrong pin" tests).
func (h *readServerHarness) client(t *testing.T, pin [32]byte) *http.Client {
	t.Helper()
	dialer := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", h.socketPath)
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // VerifyConnection replaces chain validation with pinning.
			MinVersion:         tls.VersionTLS13,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("no peer certificate presented")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if subtle.ConstantTimeCompare(sum[:], pin[:]) != 1 {
					return fmt.Errorf("server certificate does not match the pinned digest")
				}
				return nil
			},
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func (h *readServerHarness) get(t *testing.T, bearer, path, rangeHeader string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://read-socket"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	resp, err := h.client(t, h.certSHA256).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func (h *readServerHarness) del(t *testing.T, bearer, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, "https://read-socket"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := h.client(t, h.certSHA256).Do(req)
	if err != nil {
		t.Fatalf("DELETE %s: %v", path, err)
	}
	return resp
}

func drain(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func TestReadServerServesARangeEndToEnd(t *testing.T) {
	backend := newFakeRangeBackend()
	content := bytes.Repeat([]byte("abcdefgh"), 4096) // 32 KiB
	backend.put(testBucket, testPrefix+"/pages.img.zstd", content)
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=100-199")
	body, err := drain(resp)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("status = %d (%s), want 206", resp.StatusCode, body)
	}
	if want := content[100:200]; !bytes.Equal(body, want) {
		t.Errorf("body = %q, want %q", body, want)
	}
	if got, want := resp.Header.Get("Content-Range"), "bytes 100-199/*"; got != want {
		t.Errorf("Content-Range = %q, want %q", got, want)
	}
	if got, want := resp.Header.Get("Content-Length"), "100"; got != want {
		t.Errorf("Content-Length = %q, want %q", got, want)
	}
}

func TestReadServerUniform404(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 1024))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	wrongCapBytes := make([]byte, capabilityBytes)
	wrongBearer := base64.RawURLEncoding.EncodeToString(wrongCapBytes)

	cases := []struct {
		name   string
		id     string
		bearer string
		object string
	}{
		{"unknown session", "0000000000000000", bearer, "pages.img.zstd"},
		{"bad capability", id, wrongBearer, "pages.img.zstd"},
		{"missing Authorization header", id, "", "pages.img.zstd"},
		{"object outside session", id, bearer, "other.img.zstd"},
	}
	var bodies [][]byte
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.get(t, tc.bearer, fmt.Sprintf("/v1/sessions/%s/objects/%s", tc.id, tc.object), "bytes=0-9")
			body, err := drain(resp)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("status = %d, want 404", resp.StatusCode)
			}
			bodies = append(bodies, body)
		})
	}
	for i := 1; i < len(bodies); i++ {
		if !bytes.Equal(bodies[0], bodies[i]) {
			t.Errorf("404 body %q for %q differs from %q for %q: responses must be identical (no oracle)", bodies[i], cases[i].name, bodies[0], cases[0].name)
		}
	}
}

func TestReadServerExpiredSessionIs404(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 64))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	h.plugin.sessions.mu.Lock()
	h.plugin.sessions.byID[id].expiry = time.Now().Add(-time.Second)
	h.plugin.sessions.mu.Unlock()

	resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status for an expired session = %d, want 404", resp.StatusCode)
	}
}

func TestReadServerIdleSessionIs404(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 64))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	h.plugin.sessions.mu.Lock()
	h.plugin.sessions.byID[id].idleDeadline = time.Now().Add(-time.Second)
	h.plugin.sessions.mu.Unlock()

	resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status for an idled-out session = %d, want 404", resp.StatusCode)
	}
}

func TestReadServerRangeValidation(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", bytes.Repeat([]byte{1}, 1024))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	for _, tc := range []struct {
		name string
		rng  string
		want int
	}{
		{"missing", "", http.StatusBadRequest},
		{"negative start", "bytes=-10-20", http.StatusBadRequest},
		{"end before start", "bytes=50-10", http.StatusBadRequest},
		{"multi range", "bytes=0-9,20-29", http.StatusBadRequest},
		{"suffix range", "bytes=-500", http.StatusBadRequest},
		{"open ended", "bytes=500-", http.StatusBadRequest},
		{"non numeric", "bytes=a-b", http.StatusBadRequest},
		{"too long", fmt.Sprintf("bytes=0-%d", maxRangeBytes), http.StatusBadRequest},                              // maxRangeBytes+1 bytes
		{"exactly the limit", fmt.Sprintf("bytes=0-%d", maxRangeBytes-1), http.StatusRequestedRangeNotSatisfiable}, // valid shape, but object is shorter
		{"beyond the object", "bytes=2000-2009", http.StatusRequestedRangeNotSatisfiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), tc.rng)
			if _, err := drain(resp); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.want {
				t.Errorf("Range %q: status = %d, want %d", tc.rng, resp.StatusCode, tc.want)
			}
		})
	}
}

func TestReadServerConcurrencyCap(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", bytes.Repeat([]byte{1}, 1024))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")
	// Gate only the GETs below, not OpenReadSession's own authorization probe
	// (probeReadAccess), which also calls GetObjectRange and would otherwise
	// block forever waiting for a gate nothing closes until after it returns.
	backend.gate = make(chan struct{})
	// The table's default per-session concurrency is 32; hold that many in
	// flight to prove the (33rd) is refused with 503, then release them.

	results := make(chan int, sessionConcurrency+1)
	var wg sync.WaitGroup
	for i := 0; i < sessionConcurrency+1; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
			drain(resp)
			results <- resp.StatusCode
		}()
	}
	// Give every goroutine time to reach the backend gate before releasing
	// any of them; the gate itself (held before admission accounting) proves
	// they are all blocked inside the handler, past acquireRead.
	deadline := time.Now().Add(5 * time.Second)
	for backend.inFlight.Load() < sessionConcurrency && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// Also wait for the refused request to come back before releasing the
	// gate: otherwise, under load, the 33rd request can reach admission only
	// after the gate opened and a slot freed, and be served.
	for len(results) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(backend.gate)
	wg.Wait()
	close(results)

	var ok, overloaded int
	for code := range results {
		switch code {
		case http.StatusPartialContent:
			ok++
		case http.StatusServiceUnavailable:
			overloaded++
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if ok != sessionConcurrency || overloaded != 1 {
		t.Errorf("ok=%d overloaded=%d, want ok=%d overloaded=1", ok, overloaded, sessionConcurrency)
	}
}

func TestReadServerBudgetExhaustion(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", bytes.Repeat([]byte{1}, 1<<20))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")
	// Shrink the budget after opening so the test does not need to transfer
	// the real default (64 GiB) to exhaust it.
	h.plugin.sessions.mu.Lock()
	h.plugin.sessions.byID[id].byteBudget = 100
	h.plugin.sessions.mu.Unlock()

	resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-99")
	if _, err := drain(resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("first read (exactly the budget) = %d, want 206", resp.StatusCode)
	}
	resp = h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-0")
	if _, err := drain(resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("read past the budget = %d, want 403", resp.StatusCode)
	}
}

func TestReadServerDeleteGrantsAGracePeriodThenCloses(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 64))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	// A bad capability must not be able to close someone else's session.
	wrongBearer := base64.RawURLEncoding.EncodeToString(make([]byte, capabilityBytes))
	if resp := h.del(t, wrongBearer, fmt.Sprintf("/v1/sessions/%s", id)); resp.StatusCode != http.StatusNotFound {
		drain(resp)
		t.Fatalf("DELETE with the wrong capability = %d, want 404", resp.StatusCode)
	} else {
		drain(resp)
	}
	// The session must still be open.
	if resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9"); resp.StatusCode != http.StatusPartialContent {
		drain(resp)
		t.Fatalf("read after a bad-capability DELETE = %d, want 206 (session must still be open)", resp.StatusCode)
	} else {
		drain(resp)
	}

	resp := h.del(t, bearer, fmt.Sprintf("/v1/sessions/%s", id))
	drain(resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE with the right capability = %d, want 204", resp.StatusCode)
	}

	// Spec 3.2: "idle timeout 60 s after DELETE" -- a trailing read racing the
	// DELETE (e.g. gVisor's async page loader racing ate-checkpointgofer's
	// Destroy()) must still succeed inside the grace window, not 404.
	resp = h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
	drain(resp)
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("read inside the post-DELETE grace period = %d, want 206", resp.StatusCode)
	}

	// Once the grace period elapses, the session is gone.
	h.plugin.sessions.mu.Lock()
	h.plugin.sessions.byID[id].idleDeadline = time.Now().Add(-time.Second)
	h.plugin.sessions.mu.Unlock()
	resp = h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
	drain(resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("read after the post-DELETE grace period = %d, want 404", resp.StatusCode)
	}
	// DELETE is idempotent, and the same uniform 404 as everything else.
	resp = h.del(t, bearer, fmt.Sprintf("/v1/sessions/%s", id))
	drain(resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("DELETE on an already-closed session = %d, want 404", resp.StatusCode)
	}
}

func TestReadServerPinMismatchRefusesTheConnection(t *testing.T) {
	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 64))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")

	var wrongPin [32]byte
	copy(wrongPin[:], bytes.Repeat([]byte{0xAB}, 32))
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://read-socket/v1/sessions/%s/objects/pages.img.zstd", id), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Range", "bytes=0-9")
	_, err = h.client(t, wrongPin).Do(req)
	if err == nil {
		t.Fatal("a client pinned to the wrong certificate digest completed the request; it must refuse the connection")
	}
}

func TestReadServerRejectsTLS12(t *testing.T) {
	backend := newFakeRangeBackend()
	h := startReadServerHarness(t, backend)
	conn, err := net.Dial("unix", h.socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err == nil {
		t.Error("a TLS 1.2 handshake succeeded against a server required to serve TLS 1.3 only")
	}
}

func TestReadServerLogsNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))

	backend := newFakeRangeBackend()
	backend.put(testBucket, testPrefix+"/pages.img.zstd", make([]byte, 64))
	h := startReadServerHarness(t, backend)
	id, bearer := h.openSession(t, "pages.img.zstd")
	resp := h.get(t, bearer, fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9")
	drain(resp)
	resp = h.get(t, "", fmt.Sprintf("/v1/sessions/%s/objects/pages.img.zstd", id), "bytes=0-9") // trigger a 404 path too
	drain(resp)
	h.del(t, bearer, fmt.Sprintf("/v1/sessions/%s", id))

	logs := buf.String()
	if logs == "" {
		t.Fatal("expected some log output to check")
	}
	if strings.Contains(logs, bearer) {
		t.Errorf("logs contain the capability: %s", logs)
	}
	if strings.Contains(logs, "jwt") {
		t.Errorf("logs contain the actor JWT value: %s", logs)
	}
}
