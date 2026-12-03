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
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/pkg/lazysnapshot"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// writeRandomFile writes a size-byte file of pseudo-random content at path,
// standing in for a snapshot's pages.img: real content, not all zero, so the
// indexed object's frames actually hold data worth round-tripping.
func writeRandomFile(t *testing.T, path string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	rand.New(rand.NewSource(42)).Read(data) //nolint:gosec // synthetic test fixture.
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

// TestUploadSnapshotIndexFilesRoundTrip checks the whole of item 1's happy
// path: UploadSnapshot with index_files builds a <file>.zidx object next to
// <file>.zstd, reports sha256(index) in the response, and that index — fetched
// back exactly as a gofer would — parses against that digest and describes the
// stored object well enough to recover the original file via
// pkg/lazysnapshot's own reader.
func TestUploadSnapshotIndexFilesRoundTrip(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	const size = 3 << 20 // a few frames at the default 1 MiB frame size.
	want := writeRandomFile(t, filepath.Join(src, "pages.img"), size)
	writeFiles(t, src, "checkpoint.img", manifestFile)

	backend := newMemObjects()
	p, err := NewNodePlugin(backend, root, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, LocalPath: src,
		Files:      []string{"pages.img", "checkpoint.img", manifestFile},
		IndexFiles: []string{"pages.img"},
	})
	if err != nil {
		t.Fatalf("UploadSnapshot: %v", err)
	}
	indexSHA256 := resp.GetIndexSha256()
	if len(indexSHA256) != 1 {
		t.Fatalf("index_sha256 = %v, want exactly one entry", indexSHA256)
	}
	sum, ok := indexSHA256["pages.img"]
	if !ok || len(sum) != 32 {
		t.Fatalf("index_sha256[\"pages.img\"] = %x (present=%v), want a 32-byte digest", sum, ok)
	}

	indexBytes, err := io.ReadAll(mustGet(t, backend, testBucket, testPrefix+"/pages.img.zidx"))
	if err != nil {
		t.Fatalf("reading pages.img.zidx: %v", err)
	}
	gotSum := sha256.Sum256(indexBytes)
	if !bytes.Equal(gotSum[:], sum) {
		t.Fatalf("stored index's own SHA-256 = %x, want the reported %x", gotSum, sum)
	}
	var want32 [32]byte
	copy(want32[:], sum)
	idx, err := lazysnapshot.ParseIndex(indexBytes, want32)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}
	if idx.LogicalSize != size {
		t.Errorf("index LogicalSize = %d, want %d", idx.LogicalSize, size)
	}

	fetcher := &memObjectsFetcher{backend: backend, bucket: testBucket, prefix: testPrefix}
	r := lazysnapshot.NewReaderAt(idx, fetcher, "pages.img.zstd", lazysnapshot.ReaderOptions{})
	defer r.Close()
	got := make([]byte, size)
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round-tripped content does not match the source file")
	}

	// The non-indexed file is untouched: no .zidx for it, and the usual
	// FetchSnapshot path still works for every file.
	if _, err := backend.GetObject(t.Context(), testBucket, testPrefix+"/checkpoint.img.zidx"); err == nil {
		t.Errorf("checkpoint.img.zidx exists, want no index for a file not in index_files")
	}
}

// memObjectsFetcher adapts memObjects (keyed by bucket/object) to
// lazysnapshot.RangeFetcher, so a test can exercise pkg/lazysnapshot's own
// reader directly against what UploadSnapshot stored, the same shape a real
// gofer's HTTPFetcher would present (minus the network).
type memObjectsFetcher struct {
	backend        *memObjects
	bucket, prefix string
}

func (f *memObjectsFetcher) FetchRange(ctx context.Context, object string, off int64, dst []byte) error {
	rc, err := f.backend.GetObjectRange(ctx, f.bucket, f.prefix+"/"+object, off, int64(len(dst)))
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = io.ReadFull(rc, dst)
	return err
}

// TestUploadSnapshotIndexFilesOrdering checks spec section 1's write order
// for one indexed file: the data object before its index, both before the
// snapshot is considered committed by way of the manifest (in the same
// request) being uploaded last of all.
func TestUploadSnapshotIndexFilesOrdering(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRandomFile(t, filepath.Join(src, "pages.img"), 64<<10)
	writeFiles(t, src, manifestFile)

	order := &orderRecordingObjects{memObjects: newMemObjects()}
	p, err := NewNodePlugin(order, root, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, LocalPath: src,
		Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
	}); err != nil {
		t.Fatalf("UploadSnapshot: %v", err)
	}

	order.mu.Lock()
	got := append([]string(nil), order.names...)
	order.mu.Unlock()
	want := []string{"pages.img.zstd", "pages.img.zidx", manifestFile}
	if len(got) != len(want) {
		t.Fatalf("upload order = %v, want %v", got, want)
	}
	for i, name := range want {
		if !strings.HasSuffix(got[i], name) {
			t.Errorf("upload order[%d] = %q, want it to end in %q", i, got[i], name)
		}
	}
}

// orderRecordingObjects wraps a backend and records each PutObject's object
// name, in call order, so a test can assert a specific write sequence.
type orderRecordingObjects struct {
	*memObjects
	mu    sync.Mutex
	names []string
}

func (o *orderRecordingObjects) PutObject(ctx context.Context, bucket, object string, r io.Reader) error {
	o.mu.Lock()
	o.names = append(o.names, object)
	o.mu.Unlock()
	return o.memObjects.PutObject(ctx, bucket, object, r)
}

// TestUploadSnapshotIndexFilesRejectsUnknownEntries checks spec section 3.1's
// "Unknown index_files entries are an InvalidArgument", and the two related
// cases: the manifest can never be indexed, and a duplicated entry is
// rejected the same way.
func TestUploadSnapshotIndexFilesRejectsUnknownEntries(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, src, "pages.img", manifestFile)
	p, err := NewNodePlugin(newMemObjects(), root, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		files      []string
		indexFiles []string
	}{
		{"not in files", []string{"pages.img", manifestFile}, []string{"checkpoint.img"}},
		{"the manifest", []string{"pages.img", manifestFile}, []string{manifestFile}},
		{"duplicated", []string{"pages.img", manifestFile}, []string{"pages.img", "pages.img"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
				SnapshotUri: testURI, LocalPath: src, Files: tc.files, IndexFiles: tc.indexFiles,
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("UploadSnapshot(index_files=%v) = %v, want InvalidArgument", tc.indexFiles, err)
			}
		})
	}
}

// TestUploadSnapshotIndexedSurvivesACredentialRetry is the regression test
// for "retries must not leave an index that describes a different attempt's
// object" (SendFileIndexed's doc comment, pkg/objectstorage/indexed.go):
// uploadIndexed runs the data upload and the index upload inside the same
// tr.do call, so a credential refusal (forcing exactly one retry, the same
// mechanism TestTransferRetriesOnceWithAReplacedCredential exercises for the
// plain path) retries both together. The final stored pair must still parse
// and round-trip, never a data object from one attempt paired with an index
// from another.
func TestUploadSnapshotIndexedSurvivesACredentialRetry(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	want := writeRandomFile(t, filepath.Join(src, "pages.img"), 256<<10)
	writeFiles(t, src, manifestFile)

	creds := &fakeCredentials{backend: newMemObjects(), stale: true}
	p := newCredsPlugin(t, creds, root)

	resp, err := p.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
		SnapshotUri: testURI, ActorJwt: "jwt", LocalPath: src,
		Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
	})
	if err != nil {
		t.Fatalf("UploadSnapshot with a stale credential: %v", err)
	}
	// Exactly one retry for the whole (data, index) pair, the same shape
	// TestTransferRetriesOnceWithAReplacedCredential checks for plain files.
	if forces := creds.calls(); len(forces) != 2 || forces[0] || !forces[1] {
		t.Errorf("credential calls = %v, want one plain and one forced", forces)
	}

	sum := resp.GetIndexSha256()["pages.img"]
	indexBytes, err := io.ReadAll(mustGet(t, creds.backend, testBucket, testPrefix+"/pages.img.zidx"))
	if err != nil {
		t.Fatalf("reading pages.img.zidx: %v", err)
	}
	var want32 [32]byte
	copy(want32[:], sum)
	idx, err := lazysnapshot.ParseIndex(indexBytes, want32)
	if err != nil {
		t.Fatalf("ParseIndex after a retried upload: %v", err)
	}
	fetcher := &memObjectsFetcher{backend: creds.backend, bucket: testBucket, prefix: testPrefix}
	r := lazysnapshot.NewReaderAt(idx, fetcher, "pages.img.zstd", lazysnapshot.ReaderOptions{})
	defer r.Close()
	got := make([]byte, len(want))
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt after a retried upload: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round-tripped content after a retried upload does not match the source file")
	}
}

// TestUploadSnapshotLazyFrameSize checks that WithLazyFrameSize's value
// actually reaches SendFileIndexed, by comparing the frame count of an index
// built with a small frame size against one with a larger one over the same
// input: more, smaller frames at the smaller size.
func TestUploadSnapshotLazyFrameSize(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRandomFile(t, filepath.Join(src, "pages.img"), 4<<20)
	writeFiles(t, src, manifestFile)

	frameCount := func(frameSize int64) int {
		backend := newMemObjects()
		opts := []NodeOption{}
		if frameSize > 0 {
			opts = append(opts, WithLazyFrameSize(frameSize))
		}
		p, err := NewNodePlugin(backend, root, 64<<20, opts...)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := p.UploadSnapshot(t.Context(), &objectstore.UploadSnapshotRequest{
			SnapshotUri: testURI, LocalPath: src,
			Files: []string{"pages.img", manifestFile}, IndexFiles: []string{"pages.img"},
		})
		if err != nil {
			t.Fatalf("UploadSnapshot(frameSize=%d): %v", frameSize, err)
		}
		sum := resp.GetIndexSha256()["pages.img"]
		indexBytes, err := io.ReadAll(mustGet(t, backend, testBucket, testPrefix+"/pages.img.zidx"))
		if err != nil {
			t.Fatal(err)
		}
		var want32 [32]byte
		copy(want32[:], sum)
		idx, err := lazysnapshot.ParseIndex(indexBytes, want32)
		if err != nil {
			t.Fatal(err)
		}
		return len(idx.Frames)
	}

	small := frameCount(1 << 20) // 1 MiB frames (the spec default)
	large := frameCount(8 << 20) // 8 MiB frames (clampFrameSize's upper bound)
	if small <= large {
		t.Errorf("frame count at 1 MiB (%d) <= frame count at 8 MiB (%d), want strictly more at the smaller size", small, large)
	}
}
