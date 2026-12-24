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

package lazysnapshot_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	objectstorev1 "go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/objectstoreplugin"
	"go.ate.dev/substrate/pkg/lazysnapshot"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// These tests exercise pkg/lazysnapshot's client against two kinds of server:
// the real object-store plugin read server (internal/objectstoreplugin),
// started here through its exported API with a fake rangeGetter backend
// standing in for unit A's S3/GCS clients, and small hand-rolled TLS servers
// for scenarios the real server does not produce on purpose (a wrong
// Content-Range, a persistent 503, an impostor certificate).

const (
	testSnapshotURI = "gs://bucket/root/atespaces/team-a/actors/uid1/snapshots/snap1"
	testBucket      = "bucket"
	testKeyPrefix   = "root/atespaces/team-a/actors/uid1/snapshots/snap1"
)

// fakeBackend is an objectstorage.ObjectStorage that also implements the read
// server's local rangeGetter interface structurally (same method, same
// signature), standing in for the S3/GCS clients unit A adds in a parallel
// worktree.
type fakeBackend struct {
	objects map[string][]byte
}

func (b *fakeBackend) GetObject(context.Context, string, string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("fakeBackend.GetObject is not used by these tests")
}

func (b *fakeBackend) PutObject(context.Context, string, string, io.Reader) error {
	return fmt.Errorf("fakeBackend.PutObject is not used by these tests")
}

func (b *fakeBackend) GetObjectRange(_ context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	data, ok := b.objects[bucket+"/"+object]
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

// pluginHarness is a real NodePlugin + ReadServer pair over a Unix socket.
type pluginHarness struct {
	plugin     *objectstoreplugin.NodePlugin
	socket     string
	certSHA256 [32]byte
}

func startPluginHarness(t *testing.T, backend *fakeBackend) *pluginHarness {
	t.Helper()
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatalf("GenerateReadServerCert: %v", err)
	}
	dir, err := os.MkdirTemp("", "lazyclient")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "read.sock")

	plugin, err := objectstoreplugin.NewNodePlugin(backend, t.TempDir(), objectstorage.DefaultUploadMemory, objectstoreplugin.WithReadServer(socket, certSHA256))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := objectstoreplugin.NewReadServer(plugin, socket, cert)
	if err != nil {
		t.Fatal(err)
	}
	go rs.Serve()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rs.Shutdown(ctx)
	})
	return &pluginHarness{plugin: plugin, socket: socket, certSHA256: certSHA256}
}

func (h *pluginHarness) open(t *testing.T, objects ...string) (session string, capability []byte) {
	t.Helper()
	resp, err := h.plugin.OpenReadSession(context.Background(), &objectstorev1.OpenReadSessionRequest{
		SnapshotUri: testSnapshotURI, Objects: objects, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	return resp.GetSessionId(), resp.GetCapability()
}

func TestHTTPFetcherEndToEnd(t *testing.T) {
	backend := &fakeBackend{objects: map[string][]byte{
		testBucket + "/" + testKeyPrefix + "/pages.img.zstd": bytes.Repeat([]byte("0123456789abcdef"), 1<<14), // 256 KiB
	}}
	h := startPluginHarness(t, backend)
	session, capability := h.open(t, "pages.img.zstd")
	fetcher := lazysnapshot.NewHTTPFetcher(h.socket, h.certSHA256[:], session, capability)
	t.Cleanup(func() { fetcher.Close() })

	want := backend.objects[testBucket+"/"+testKeyPrefix+"/pages.img.zstd"]

	dst := make([]byte, 1000)
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 100, dst); err != nil {
		t.Fatalf("FetchRange(100, 1000): %v", err)
	}
	if !bytes.Equal(dst, want[100:1100]) {
		t.Errorf("FetchRange(100,1000) = %q, want %q", dst, want[100:1100])
	}

	tail := make([]byte, 16)
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", int64(len(want))-16, tail); err != nil {
		t.Fatalf("FetchRange(tail): %v", err)
	}
	if !bytes.Equal(tail, want[len(want)-16:]) {
		t.Errorf("FetchRange(tail) = %q, want %q", tail, want[len(want)-16:])
	}
}

// TestHTTPFetcherCloseSendsDELETE checks that Close reaches the server (DELETE
// the session) and is idempotent. It does not assert that a read after Close
// fails outright: spec 3.2's post-DELETE grace period (idle timeout 60 s
// after DELETE) means the session stays reachable for a trailing read for a
// while, by design (internal/objectstoreplugin/session_test.go and
// readserver_test.go cover that timing at the server, where the session
// table's clock can be moved forward without sleeping; this package has no
// access to it from outside).
func TestHTTPFetcherCloseSendsDELETE(t *testing.T) {
	backend := &fakeBackend{objects: map[string][]byte{
		testBucket + "/" + testKeyPrefix + "/pages.img.zstd": make([]byte, 64),
	}}
	h := startPluginHarness(t, backend)
	session, capability := h.open(t, "pages.img.zstd")
	fetcher := lazysnapshot.NewHTTPFetcher(h.socket, h.certSHA256[:], session, capability)

	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 0, make([]byte, 8)); err != nil {
		t.Fatalf("FetchRange before Close: %v", err)
	}
	if err := fetcher.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Inside the post-DELETE grace period, not gone outright: a read racing
	// Close (or one just after it) must still succeed.
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 0, make([]byte, 8)); err != nil {
		t.Errorf("FetchRange within the post-Close grace period = %v, want success", err)
	}
	// Close is idempotent: a second DELETE on an already-closed session is a
	// 404, which the client treats as "already closed", not an error.
	if err := fetcher.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// recordingServer is a minimal TLS server over a Unix socket, independent of
// the real ReadServer, for scenarios it would never itself produce.
type recordingServer struct {
	socket string
	calls  atomic.Int32
	mu     sync.Mutex
	hdrs   []http.Header
}

func startRecordingServer(t *testing.T, cert tls.Certificate, handler http.HandlerFunc) *recordingServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "attacker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "read.sock")
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	rs := &recordingServer{socket: socket}
	srv := &http.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rs.calls.Add(1)
			rs.mu.Lock()
			rs.hdrs = append(rs.hdrs, r.Header.Clone())
			rs.mu.Unlock()
			handler(w, r)
		}),
	}
	go srv.ServeTLS(lis, "", "")
	t.Cleanup(func() { srv.Close() })
	return rs
}

func (s *recordingServer) capabilityWasSent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hdrs {
		if h.Get("Authorization") != "" {
			return true
		}
	}
	return false
}

func TestHTTPFetcherPinMismatchRefusesAndNeverSendsCapability(t *testing.T) {
	serverCert, _, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	var wrongPin [32]byte
	copy(wrongPin[:], bytes.Repeat([]byte{0x42}, 32)) // deliberately not the server's real digest

	rs := startRecordingServer(t, serverCert, func(w http.ResponseWriter, r *http.Request) {
		t.Error("the handler must never be reached when the client's pin does not match")
		w.WriteHeader(http.StatusOK)
	})

	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, wrongPin[:], "session1", []byte("capability-should-never-be-sent"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = fetcher.FetchRange(ctx, "pages.img.zstd", 0, make([]byte, 8))
	if err == nil {
		t.Fatal("FetchRange against a server with the wrong certificate digest succeeded; it must fail closed")
	}
	if rs.capabilityWasSent() {
		t.Error("the capability was sent to a server whose certificate did not match the pin")
	}
}

func TestHTTPFetcherSocketSquattingFailsClosed(t *testing.T) {
	// A legitimate session, opened through the real plugin, whose socket path
	// an attacker then takes over with a listener of its own (the scenario
	// S2 names: "any worker pod on the node can reach, unlink or replace a
	// socket under /var/lib/ate").
	backend := &fakeBackend{objects: map[string][]byte{
		testBucket + "/" + testKeyPrefix + "/pages.img.zstd": make([]byte, 64),
	}}
	h := startPluginHarness(t, backend)
	session, capability := h.open(t, "pages.img.zstd")
	fetcher := lazysnapshot.NewHTTPFetcher(h.socket, h.certSHA256[:], session, capability)

	// Squat on the exact same path with a different certificate.
	if err := os.Remove(h.socket); err != nil {
		t.Fatal(err)
	}
	attackerCert, _, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("unix", h.socket)
	if err != nil {
		t.Fatal(err)
	}
	var capabilitySent atomic.Bool
	attacker := &http.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{attackerCert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				capabilitySent.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go attacker.ServeTLS(lis, "", "")
	t.Cleanup(func() { attacker.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := fetcher.FetchRange(ctx, "pages.img.zstd", 0, make([]byte, 8)); err == nil {
		t.Fatal("FetchRange against a squatted socket succeeded; the client must still pin the original certificate and fail closed")
	}
	if capabilitySent.Load() {
		t.Error("the capability reached the squatter")
	}
}

func TestHTTPFetcherRetriesOn503(t *testing.T) {
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	rs := startRecordingServer(t, cert, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body := []byte("retried-ok!")
		w.Header().Set("Content-Range", "bytes 0-10/*")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body)
	})

	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, certSHA256[:], "session1", []byte("capability"))
	dst := make([]byte, 11)
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 0, dst); err != nil {
		t.Fatalf("FetchRange after two 503s: %v", err)
	}
	if string(dst) != "retried-ok!" {
		t.Errorf("FetchRange = %q, want %q", dst, "retried-ok!")
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("server saw %d calls, want 3 (two 503s then success)", got)
	}
}

func TestHTTPFetcherRejectsMismatchedContentRange(t *testing.T) {
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	rs := startRecordingServer(t, cert, func(w http.ResponseWriter, r *http.Request) {
		body := []byte("0123456789")
		w.Header().Set("Content-Range", "bytes 1000-1009/*") // does not match the request
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body)
	})
	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, certSHA256[:], "session1", []byte("capability"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fetcher.FetchRange(ctx, "pages.img.zstd", 0, make([]byte, 10)); err == nil {
		t.Fatal("FetchRange accepted a response whose Content-Range did not match the request")
	}
	// A deliberate, well-formed wrong answer is not retried: it is not a
	// transport error or a 503, so retrying it would not change anything.
	if got := rs.calls.Load(); got != 1 {
		t.Errorf("server saw %d calls, want exactly 1 (no retry on a mismatched Content-Range)", got)
	}
}

func TestHTTPFetcherRejectsShortBody(t *testing.T) {
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	rs := startRecordingServer(t, cert, func(w http.ResponseWriter, r *http.Request) {
		body := []byte("short")
		w.Header().Set("Content-Range", "bytes 0-9/*")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body) // fewer bytes than Content-Length promised
	})
	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, certSHA256[:], "session1", []byte("capability"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fetcher.FetchRange(ctx, "pages.img.zstd", 0, make([]byte, 10)); err == nil {
		t.Fatal("FetchRange accepted a short body")
	}
}

func TestHTTPFetcherRedactsErrorBodyAndChecksOverflow(t *testing.T) {
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	const secretBody = "TOP-SECRET-TOKEN-REFLECTION"
	rs := startRecordingServer(t, cert, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(secretBody))
	})
	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, certSHA256[:], "session1", []byte("capability"))
	err = fetcher.FetchRange(t.Context(), "pages.img.zstd", 0, make([]byte, 10))
	if err == nil {
		t.Fatal("FetchRange accepted 500 response")
	}
	if strings.Contains(err.Error(), secretBody) {
		t.Fatalf("FetchRange error leaked peer response body: %v", err)
	}
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 1<<62, make([]byte, 10)); err == nil {
		// Sanity: valid high offset hits server (500) rather than panicking.
		t.Fatal("expected error")
	}
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", (1<<63)-5, make([]byte, 10)); err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("FetchRange overflow = %v, want overflow error", err)
	}
}

func TestHTTPFetcherChunksRangesOver16MiB(t *testing.T) {
	cert, certSHA256, err := objectstoreplugin.GenerateReadServerCert()
	if err != nil {
		t.Fatal(err)
	}
	const size = 16<<20 + 64<<10 // MaxFrameComp: slightly over 16 MiB
	rs := startRecordingServer(t, cert, func(w http.ResponseWriter, r *http.Request) {
		var start, end int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		n := end - start + 1
		if n > 16<<20 {
			http.Error(w, "range too large", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", n))
		w.WriteHeader(http.StatusPartialContent)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte((start + int64(i)) & 0xff)
		}
		_, _ = w.Write(buf)
	})
	fetcher := lazysnapshot.NewHTTPFetcher(rs.socket, certSHA256[:], "session1", []byte("capability"))
	dst := make([]byte, size)
	if err := fetcher.FetchRange(t.Context(), "pages.img.zstd", 0, dst); err != nil {
		t.Fatalf("FetchRange(>16 MiB): %v", err)
	}
	if got := rs.calls.Load(); got != 2 {
		t.Errorf("server saw %d calls, want 2 chunked wire ranges", got)
	}
	for i := range dst {
		if dst[i] != byte(i&0xff) {
			t.Fatalf("byte %d = %d, want %d", i, dst[i], byte(i&0xff))
		}
	}
}
