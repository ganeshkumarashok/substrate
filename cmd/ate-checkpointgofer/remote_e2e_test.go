//go:build linux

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

// This file is item 4(b)'s end-to-end test: remote mode, driven through the
// real gVisor stateipc/urpc client (as e2e_test.go's TestEndToEndPassthrough
// does for passthrough mode), with the real (non-substituted) newRemoteFile
// reading a real indexed object from a real TLS server on a real Unix
// socket - as close to a real restore as this unit can get without an
// actual object-store plugin or gVisor sentry. The plugin itself lives in a
// different Go module (internal/objectstoreplugin, go.ate.dev/substrate)
// that this nested module cannot import, so fakePluginServer below is a
// minimal, httptest-based stand-in for its read server
// (readserver.go there), serving exactly the routes and response shape
// lazysnapshot.HTTPFetcher needs.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
)

// fakePluginServer is a minimal stand-in for the real object-store plugin's
// read server: a fixed set of named objects served by exact byte range, one
// session id, and one capability that authorizes every request - everything
// lazysnapshot.HTTPFetcher (and, through it, this package's own newRemoteFile)
// needs, nothing more.
type fakePluginServer struct {
	mu      sync.Mutex
	objects map[string][]byte
	session string
	bearer  string // "Bearer <base64url capability>"; the one value that authorizes.
	deleted bool
}

func newFakePluginServer(session string, capability []byte) *fakePluginServer {
	return &fakePluginServer{
		objects: map[string][]byte{},
		session: session,
		bearer:  "Bearer " + base64.RawURLEncoding.EncodeToString(capability),
	}
}

func (s *fakePluginServer) put(object string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[object] = data
}

func (s *fakePluginServer) wasDeleted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleted
}

func (s *fakePluginServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sessions/{id}/objects/{name...}", s.handleGet)
	mux.HandleFunc("DELETE /v1/sessions/{id}", s.handleDelete)
	return mux
}

func (s *fakePluginServer) authorized(r *http.Request, id string) bool {
	return id == s.session && r.Header.Get("Authorization") == s.bearer
}

func (s *fakePluginServer) handleGet(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r, r.PathValue("id")) {
		http.NotFound(w, r)
		return
	}
	off, n, err := parseTestRangeHeader(r.Header.Get("Range"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	data, ok := s.objects[r.PathValue("name")]
	s.mu.Unlock()
	if !ok || off < 0 || n < 0 || off+n > int64(len(data)) {
		http.Error(w, "range out of bounds", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/*", off, off+n-1))
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusPartialContent)
	w.Write(data[off : off+n])
}

func (s *fakePluginServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r, r.PathValue("id")) {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	s.deleted = true
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// parseTestRangeHeader accepts exactly the one form lazysnapshot.HTTPFetcher
// ever sends ("bytes=<start>-<end>"), enough to serve it - this is a test
// double for the real plugin's own (considerably more defensive)
// parseRangeHeader, not a replacement for it.
func parseTestRangeHeader(header string) (off, n int64, err error) {
	const prefix = "bytes="
	if !strings.HasPrefix(header, prefix) {
		return 0, 0, fmt.Errorf("missing Range header")
	}
	a, b, ok := strings.Cut(strings.TrimPrefix(header, prefix), "-")
	if !ok {
		return 0, 0, fmt.Errorf("bad Range header")
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	end, err := strconv.ParseInt(b, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return start, end - start + 1, nil
}

// generateTestCert returns a fresh, self-signed ECDSA P-256 certificate (the
// same shape the real plugin's GenerateReadServerCert produces, reproduced
// here since this module cannot import that one) and the SHA-256 of its DER
// leaf, for lazysnapshot.HTTPFetcher's pin.
func generateTestCert(t *testing.T) (tls.Certificate, [32]byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "fake plugin read server"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256.Sum256(der)
}

// startFakePluginServer is the "httptest-style TLS server on a Unix socket"
// item 4(b) asks for: an httptest.Server whose Listener is swapped for a
// real net.Listen("unix", ...) before StartTLS, so lazysnapshot.HTTPFetcher
// dials and pins it exactly as it would the real plugin's read server.
func startFakePluginServer(t *testing.T, sockPath string, handler http.Handler, cert tls.Certificate) *httptest.Server {
	t.Helper()
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listening on %s: %v", sockPath, err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Listener.Close()
	ts.Listener = l
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

// remoteGoferConfig builds the *config remote mode needs for one pages.img
// entry, wired to a fakePluginServer already listening at sockPath.
func remoteGoferConfig(dir, sockPath string, certSHA256 [32]byte, session string, capability []byte, indexSHA256 [32]byte) *config {
	return &config{
		V:          1,
		RestoreDir: dir,
		Socket:     sockPath,
		CertSHA256: hex.EncodeToString(certSHA256[:]),
		Session:    session,
		Capability: base64.RawURLEncoding.EncodeToString(capability),
		Files: map[string]lazyFile{
			checkpointfiles.PagesFileName: {
				Data: "pages.img.zstd", Index: "pages.img.zidx",
				IndexSHA256: hex.EncodeToString(indexSHA256[:]),
			},
		},
	}
}

// TestRemoteModeEndToEndThroughRealSockets is item 4(b): pages.img served
// remotely, through the real stateipc/urpc client, the real (production)
// newRemoteFile, a real TLS connection over a real Unix socket, and a real
// indexed object (built with pkg/lazysnapshot's own IndexBuilder/ParseIndex,
// via buildIndexedFixture in remote_test.go) - compared byte for byte
// against the source. checkpoint.img and pages_meta.img are served
// side by side from restore_dir in the same request, exactly as a real
// mixed local+remote restore would.
func TestRemoteModeEndToEndThroughRealSockets(t *testing.T) {
	requireNoSharedSession(t)
	want := bytes.Repeat([]byte("real-remote-mode-end-to-end "), 2000) // ~56 KiB, several frames.
	dataObj, idxObj, digest := buildIndexedFixture(t, want)

	cert, certSHA256 := generateTestCert(t)
	capability := []byte("test-capability-bytes-not-a-real-secret")
	const session = "sess-remote-e2e"
	srv := newFakePluginServer(session, capability)
	srv.put("pages.img.zstd", dataObj)
	srv.put("pages.img.zidx", idxObj)

	sockDir, err := os.MkdirTemp("", "remote-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "plugin-read.sock")
	startFakePluginServer(t, sockPath, srv.handler(), cert)

	dir := t.TempDir()
	localFiles := map[string][]byte{
		checkpointfiles.StateFileName:         []byte("real end-to-end checkpoint.img"),
		checkpointfiles.PagesMetadataFileName: []byte("real end-to-end pages_meta.img"),
	}
	for name, content := range localFiles {
		writeRestoreFile(t, dir, name, content)
	}

	cfg := remoteGoferConfig(dir, sockPath, certSHA256, session, capability, digest)
	srvGofer := newTestServer(t, cfg)
	client := startE2EServer(t, srvGofer)

	ar, err := client.OpenRead(checkpointfiles.PagesFileName)
	if err != nil {
		t.Fatalf("client.OpenRead(pages.img) through real remote mode: %v", err)
	}
	got := clientReadAll(t, ar, len(want), 4096, 8)
	if !bytes.Equal(got, want) {
		t.Error("remote pages.img content over the real socket does not match the source")
	}
	if err := ar.Close(); err != nil {
		t.Errorf("pages.img Close: %v", err)
	}

	for name, wantContent := range localFiles {
		ar, err := client.OpenRead(name)
		if err != nil {
			t.Fatalf("client.OpenRead(%s): %v", name, err)
		}
		got := clientReadAll(t, ar, len(wantContent), 64, 1)
		if !bytes.Equal(got, wantContent) {
			t.Errorf("%s content mismatch", name)
		}
		if err := ar.Close(); err != nil {
			t.Errorf("%s Close: %v", name, err)
		}
	}

	if !srv.wasDeleted() {
		t.Error("the plugin session was never DELETEd after the remote file closed")
	}
}

// TestRemoteModeEndToEndFailsClosedOnBadCapability is item 4(b)'s fail-closed
// test: a gofer configured with a capability the plugin does not recognize
// (as if ateworker had been handed a stale or forged one) must have OpenRead
// fail over the wire - promptly, with an error - never hang, retry forever,
// or silently serve zeros (S7).
func TestRemoteModeEndToEndFailsClosedOnBadCapability(t *testing.T) {
	requireNoSharedSession(t)
	want := []byte("should never be served")
	dataObj, idxObj, digest := buildIndexedFixture(t, want)

	cert, certSHA256 := generateTestCert(t)
	const session = "sess-remote-e2e-bad-cap"
	srv := newFakePluginServer(session, []byte("the-real-capability"))
	srv.put("pages.img.zstd", dataObj)
	srv.put("pages.img.zidx", idxObj)

	sockDir, err := os.MkdirTemp("", "remote-e2e-bad-cap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "plugin-read.sock")
	startFakePluginServer(t, sockPath, srv.handler(), cert)

	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	writeRestoreFile(t, dir, checkpointfiles.PagesMetadataFileName, []byte("x"))

	wrongCapability := []byte("a-different-capability-the-plugin-never-issued")
	cfg := remoteGoferConfig(dir, sockPath, certSHA256, session, wrongCapability, digest)
	srvGofer := newTestServer(t, cfg)
	client := startE2EServer(t, srvGofer)

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := client.OpenRead(checkpointfiles.PagesFileName); err == nil {
			t.Error("client.OpenRead(pages.img) with a capability the plugin never issued succeeded, want a refusal")
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("client.OpenRead did not fail within 10s; remote mode did not fail closed promptly")
	}
}
