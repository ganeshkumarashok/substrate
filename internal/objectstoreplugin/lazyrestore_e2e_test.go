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

// This file is the root module's end-to-end test of the whole lazy-restore
// data path without gVisor: a real NodePlugin.UploadSnapshot builds a
// `<file>.zidx` index for an indexed file, a real OpenReadSession authorizes
// a session against it, a real ReadServer serves it over a real (TLS,
// Unix-socket) connection, and a real pkg/lazysnapshot.HTTPFetcher +
// ParseIndex + ReaderAt read it back - exactly the chain
// cmd/ate-checkpointgofer's remote.go drives for real, minus the gVisor
// wire protocol in front of it (that part is end-to-end tested in
// cmd/ate-checkpointgofer's own e2e_test.go, against a fake remoteFile,
// since this module cannot import gVisor's stateipc at all - see that
// package's go.mod).
package objectstoreplugin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/pkg/lazysnapshot"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// lazyRestoreFixture is a running NodePlugin + ReadServer pair, backed by a
// real memObjects store (unlike readServerHarness's fakeRangeBackend, this
// one also serves PutObject, so a real UploadSnapshot can populate it
// before a session reads it back).
type lazyRestoreFixture struct {
	plugin     *NodePlugin
	rs         *ReadServer
	backend    *memObjects
	socketPath string
	certSHA256 [32]byte
}

func startLazyRestoreFixture(t *testing.T, root string, opts ...NodeOption) *lazyRestoreFixture {
	t.Helper()
	cert, certSHA256, err := GenerateReadServerCert()
	if err != nil {
		t.Fatalf("GenerateReadServerCert: %v", err)
	}
	// Unix socket paths are length-limited; t.TempDir can exceed that on macOS.
	sockDir, err := os.MkdirTemp("", "lazy-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "read.sock")

	backend := newMemObjects()
	allOpts := append([]NodeOption{WithReadServer(sockPath, certSHA256)}, opts...)
	plugin, err := NewNodePlugin(backend, root, objectstorage.DefaultUploadMemory, allOpts...)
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
	return &lazyRestoreFixture{plugin: plugin, rs: rs, backend: backend, socketPath: sockPath, certSHA256: certSHA256}
}

// openSessionAndFetcher opens a real session (the same RPC atelet makes) for
// objects and returns a lazysnapshot.HTTPFetcher ready to read through it.
// The caller must Close the fetcher.
func (f *lazyRestoreFixture) openSessionAndFetcher(t *testing.T, objects ...string) *lazysnapshot.HTTPFetcher {
	t.Helper()
	resp, err := f.plugin.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: objects, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	return lazysnapshot.NewHTTPFetcher(f.socketPath, f.certSHA256[:], resp.GetSessionId(), resp.GetCapability())
}

// fetchFullIndex fetches indexObject in full over fetcher, using exactly the
// two-step (header, then the rest) fetch cmd/ate-checkpointgofer's remote.go
// uses, since the index's exact size is never in a restoring caller's
// config: fetch lazysnapshot.HeaderBytes, size the whole object with
// lazysnapshot.IndexLength, fetch the remainder.
func fetchFullIndex(t *testing.T, ctx context.Context, fetcher *lazysnapshot.HTTPFetcher, indexObject string) []byte {
	t.Helper()
	header := make([]byte, lazysnapshot.HeaderBytes)
	if err := fetcher.FetchRange(ctx, indexObject, 0, header); err != nil {
		t.Fatalf("fetching index header: %v", err)
	}
	total, err := lazysnapshot.IndexLength(header)
	if err != nil {
		t.Fatalf("IndexLength: %v", err)
	}
	buf := make([]byte, total)
	copy(buf, header)
	if total > int64(len(header)) {
		if err := fetcher.FetchRange(ctx, indexObject, int64(len(header)), buf[len(header):]); err != nil {
			t.Fatalf("fetching index remainder: %v", err)
		}
	}
	return buf
}

// sparseLikeFile returns size pseudo-random bytes with a zeroed middle
// quarter, standing in for a VM memory image's free RAM - the same fixture
// shape pkg/objectstorage's own SendFileIndexed end-to-end tests use.
func sparseLikeFile(seed int64, size int) []byte {
	b := make([]byte, size)
	rand.New(rand.NewSource(seed)).Read(b) //nolint:gosec // synthetic test fixture.
	for i := size / 4; i < size/2; i++ {
		b[i] = 0
	}
	return b
}

// TestLazyRestoreEndToEndThroughRealSockets is item 4(a): upload a random
// (sparse-like) file through a real UploadSnapshot with index_files, open a
// real session, and read it back - the whole file, then several random
// ranges - through a real HTTPFetcher/ParseIndex/ReaderAt over the real
// ReadServer socket, checking every byte against the source.
func TestLazyRestoreEndToEndThroughRealSockets(t *testing.T) {
	const size = 3 << 20 // a few MiB, several frames at the default 1 MiB frame size.
	want := sparseLikeFile(99, size)

	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pages.img"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, src, manifestFile)

	f := startLazyRestoreFixture(t, root, WithLazyFrameSize(1<<20))

	uploadResp, err := f.plugin.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, LocalPath: src,
		Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
	})
	if err != nil {
		t.Fatalf("UploadSnapshot: %v", err)
	}
	wantDigest := uploadResp.GetIndexSha256()["pages.img"]
	if len(wantDigest) != 32 {
		t.Fatalf("index_sha256[pages.img] = %x, want a 32-byte digest", wantDigest)
	}

	fetcher := f.openSessionAndFetcher(t, "pages.img.zstd", "pages.img.zidx")
	defer fetcher.Close()
	ctx := t.Context()

	indexBytes := fetchFullIndex(t, ctx, fetcher, "pages.img.zidx")
	var want32 [32]byte
	copy(want32[:], wantDigest)
	idx, err := lazysnapshot.ParseIndex(indexBytes, want32)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}
	if idx.LogicalSize != size {
		t.Fatalf("LogicalSize = %d, want %d", idx.LogicalSize, size)
	}

	r := lazysnapshot.NewReaderAt(idx, fetcher, "pages.img.zstd", lazysnapshot.ReaderOptions{})
	defer r.Close()

	got := make([]byte, size)
	if _, err := r.ReadAtContext(ctx, got, 0); err != nil {
		t.Fatalf("whole-file ReadAt: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("whole-file round trip through the real socket does not match the source")
	}

	rng := rand.New(rand.NewSource(7)) //nolint:gosec // test fixture.
	for i := 0; i < 20; i++ {
		off := rng.Intn(size)
		n := rng.Intn(size-off) + 1
		buf := make([]byte, n)
		if _, err := r.ReadAtContext(ctx, buf, int64(off)); err != nil {
			t.Fatalf("random ReadAt(off=%d, n=%d): %v", off, n, err)
		}
		if !bytes.Equal(buf, want[off:off+n]) {
			t.Fatalf("random ReadAt(off=%d, n=%d) mismatch", off, n)
		}
	}

	st := r.Stats()
	if st.Fetches == 0 {
		t.Error("Stats().Fetches = 0 after real reads")
	}
	if st.DigestFailures != 0 {
		t.Errorf("Stats().DigestFailures = %d, want 0", st.DigestFailures)
	}
}

// TestLazyRestoreEndToEndRejectsTamperedIndex is a tamper test (item 4(a)):
// if the index object stored on the backend is corrupted after upload (a
// compromised or buggy backend, not the honest write UploadSnapshot just
// made), ParseIndex - run against the manifest's own recorded digest, fetched
// for real over the socket - must refuse it (S3), never hand back a parsed
// Index built from the wrong bytes.
func TestLazyRestoreEndToEndRejectsTamperedIndex(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	want := sparseLikeFile(5, 256<<10)
	if err := os.WriteFile(filepath.Join(src, "pages.img"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, src, manifestFile)

	f := startLazyRestoreFixture(t, root)
	uploadResp, err := f.plugin.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, LocalPath: src,
		Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
	})
	if err != nil {
		t.Fatalf("UploadSnapshot: %v", err)
	}
	wantDigest := uploadResp.GetIndexSha256()["pages.img"]

	// Corrupt the stored index in place, as if the backend (or something
	// between it and this read) had tampered with or corrupted it.
	indexKey := testPrefix + "/pages.img.zidx"
	stored, err := io.ReadAll(mustGet(t, f.backend, testBucket, indexKey))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(stored)
	corrupt[0] ^= 0xFF
	if err := f.backend.PutObject(t.Context(), testBucket, indexKey, bytes.NewReader(corrupt)); err != nil {
		t.Fatal(err)
	}

	fetcher := f.openSessionAndFetcher(t, "pages.img.zidx")
	defer fetcher.Close()
	indexBytes := fetchFullIndex(t, context.Background(), fetcher, "pages.img.zidx")

	var want32 [32]byte
	copy(want32[:], wantDigest)
	if _, err := lazysnapshot.ParseIndex(indexBytes, want32); err == nil {
		t.Fatal("ParseIndex accepted a tampered index fetched over the real socket, want error")
	}
}

// TestLazyRestoreEndToEndRejectsTamperedFrame is a tamper test (item 4(a)):
// a single flipped byte in the stored data object's first compressed frame -
// the index itself is untouched and parses fine - must surface as a digest
// failure from ReadAt, never silently-wrong decoded bytes (S3).
func TestLazyRestoreEndToEndRejectsTamperedFrame(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	want := sparseLikeFile(13, 256<<10)
	if err := os.WriteFile(filepath.Join(src, "pages.img"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, src, manifestFile)

	f := startLazyRestoreFixture(t, root)
	uploadResp, err := f.plugin.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, LocalPath: src,
		Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
	})
	if err != nil {
		t.Fatalf("UploadSnapshot: %v", err)
	}
	wantDigest := uploadResp.GetIndexSha256()["pages.img"]

	fetcher := f.openSessionAndFetcher(t, "pages.img.zstd", "pages.img.zidx")
	defer fetcher.Close()
	ctx := t.Context()
	indexBytes := fetchFullIndex(t, ctx, fetcher, "pages.img.zidx")
	var want32 [32]byte
	copy(want32[:], wantDigest)
	idx, err := lazysnapshot.ParseIndex(indexBytes, want32)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}

	// Flip a byte inside the first frame's compressed bytes - StreamStart
	// skips the sparse layout's leading, unindexed marker (bytes [0,
	// StreamStart) are never fetched by ReaderAt at all, see its doc
	// comment, so tampering there would be invisible to this test, not a
	// regression in the reader).
	dataKey := testPrefix + "/pages.img.zstd"
	stored, err := io.ReadAll(mustGet(t, f.backend, testBucket, dataKey))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(stored)
	corrupt[idx.StreamStart+1] ^= 0xFF
	if err := f.backend.PutObject(t.Context(), testBucket, dataKey, bytes.NewReader(corrupt)); err != nil {
		t.Fatal(err)
	}

	r := lazysnapshot.NewReaderAt(idx, fetcher, "pages.img.zstd", lazysnapshot.ReaderOptions{})
	defer r.Close()
	got := make([]byte, len(want))
	_, err = r.ReadAtContext(ctx, got, 0)
	if err == nil {
		t.Fatal("ReadAt over a tampered frame succeeded, want a frame digest error")
	}
	if !errors.Is(err, lazysnapshot.ErrFrameDigest) {
		t.Errorf("err = %v, want it to wrap lazysnapshot.ErrFrameDigest", err)
	}
	if bytes.Equal(got, want[:len(got)]) {
		t.Error("ReadAt returned the correct bytes despite a digest failure, want no partial/silent success")
	}
}
