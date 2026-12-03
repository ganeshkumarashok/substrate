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

package objectstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// TestSendFileIndexedEndToEnd drives the real public entry point, through
// both the buffered (non-streaming) and streaming (GCS-like) upload paths,
// and checks the returned index parses and reads back the source exactly.
func TestSendFileIndexedEndToEnd(t *testing.T) {
	const size = 6 << 20
	want := make([]byte, size)
	rand.New(rand.NewSource(7)).Read(want) //nolint:gosec // test fixture.
	// Punch a hole in the middle, like a VM memory image's free RAM.
	for i := 2 << 20; i < 4<<20; i++ {
		want[i] = 0
	}

	dir := t.TempDir()
	srcPath := filepath.Join(dir, "pages.img")
	if err := os.WriteFile(srcPath, want, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		store func() ObjectStorage
	}{
		{"buffered", func() ObjectStorage { return newMemStore() }},
		{"streaming", func() ObjectStorage { return &streamingMemStore{newMemStore()} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.store()
			u := &Uploader{client: store, budget: defaultUploadBudget}

			src, err := os.Open(srcPath)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()

			indexBytes, err := u.SendFileIndexed(context.Background(), "gs://bucket/snap/pages.img.zstd", src, 1<<20)
			if err != nil {
				t.Fatalf("SendFileIndexed: %v", err)
			}

			digest := sha256.Sum256(indexBytes)
			idx, err := lazysnapshot.ParseIndex(indexBytes, digest)
			if err != nil {
				t.Fatalf("ParseIndex: %v", err)
			}
			if idx.LogicalSize != size {
				t.Fatalf("LogicalSize = %d, want %d", idx.LogicalSize, size)
			}

			stored := memStoreBytes(t, store, "bucket/snap/pages.img.zstd")
			r := lazysnapshot.NewReaderAt(idx, bufFetcher{data: stored}, "obj", lazysnapshot.ReaderOptions{})
			defer r.Close()
			checkWholeAndRandomReads(t, r, want)
		})
	}
}

// memStoreBytes returns the object s stored at key, unwrapping the
// streamingMemStore wrapper if store is one.
func memStoreBytes(t *testing.T, store ObjectStorage, key string) []byte {
	t.Helper()
	switch s := store.(type) {
	case *memStore:
		b, ok := s.m[key]
		if !ok {
			t.Fatalf("no object stored at %q", key)
		}
		return b
	case *streamingMemStore:
		return memStoreBytes(t, s.memStore, key)
	default:
		t.Fatalf("unsupported store type %T", store)
		return nil
	}
}

// TestSendFileIndexedDetectsFrameCorruption proves the integration (real
// SendFileIndexed output, through ParseIndex and NewReaderAt) fails closed on
// a single flipped byte in a compressed frame (S3): no partial data returned.
func TestSendFileIndexedDetectsFrameCorruption(t *testing.T) {
	const size = 3 << 20
	want := make([]byte, size)
	rand.New(rand.NewSource(11)).Read(want) //nolint:gosec // test fixture.

	dir := t.TempDir()
	srcPath := filepath.Join(dir, "pages.img")
	if err := os.WriteFile(srcPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	u := &Uploader{client: newMemStore(), budget: defaultUploadBudget}
	indexBytes, err := u.SendFileIndexed(context.Background(), "gs://bucket/snap/pages.img.zstd", src, 1<<20)
	if err != nil {
		t.Fatalf("SendFileIndexed: %v", err)
	}
	digest := sha256.Sum256(indexBytes)
	idx, err := lazysnapshot.ParseIndex(indexBytes, digest)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}
	stored := memStoreBytes(t, u.client, "bucket/snap/pages.img.zstd")

	corrupt := bytes.Clone(stored)
	// Flip a byte inside the first frame's compressed bytes (streamStart
	// skips the sparse magic+version; the frame data follows immediately).
	corrupt[idx.StreamStart+1] ^= 0xFF

	r := lazysnapshot.NewReaderAt(idx, bufFetcher{data: corrupt}, "obj", lazysnapshot.ReaderOptions{})
	defer r.Close()
	buf := make([]byte, size)
	n, err := r.ReadAt(buf, 0)
	if err == nil {
		t.Fatal("ReadAt over a corrupted frame succeeded, want an error")
	}
	if n != 0 {
		t.Fatalf("ReadAt returned %d bytes on a digest failure, want 0 (no partial data)", n)
	}
}
