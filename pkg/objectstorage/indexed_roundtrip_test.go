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
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// bufFetcher serves ranges of an in-memory object, as if it were the uploaded
// `.zstd` object: it is the pkg/lazysnapshot.RangeFetcher a real HTTP or S3/GCS
// client would be in production.
type bufFetcher struct{ data []byte }

func (b bufFetcher) FetchRange(_ context.Context, _ string, off int64, dst []byte) error {
	if off < 0 || off > int64(len(b.data)) || int64(len(b.data))-off < int64(len(dst)) {
		return fmt.Errorf("range %d+%d out of bounds (object is %d bytes)", off, len(dst), len(b.data))
	}
	copy(dst, b.data[off:off+int64(len(dst))])
	return nil
}

// indexedCase is one source-file layout for the indexed round-trip tests:
// size, with regions ([off, length) pairs) filled with pseudo-random bytes
// (everything else is a hole).
type indexedCase struct {
	name    string
	size    int64
	regions [][2]int64
}

// indexedRoundTripCases covers the shapes spec section T calls out: holes at
// start/end, a 1-byte extent, an empty file, sizes around frame boundaries,
// and an object over 8 MiB.
func indexedRoundTripCases() []indexedCase {
	const M = 1 << 20
	return []indexedCase{
		{"empty", 0, nil},
		{"all-hole", 3 * M, nil},
		{"leading-hole", 2 * M, [][2]int64{{M, 64 << 10}}},
		{"trailing-hole", 2 * M, [][2]int64{{0, 64 << 10}}},
		{"one-byte-extent-start", M, [][2]int64{{0, 1}}},
		{"one-byte-extent-end", M, [][2]int64{{M - 1, 1}}},
		{"one-byte-extent-midfile", M, [][2]int64{{M / 2, 1}}},
		{"exactly-one-frame", M, [][2]int64{{0, M}}},
		{"one-byte-over-a-frame", M + 1, [][2]int64{{0, M + 1}}},
		{"one-byte-under-a-frame", M - 1, [][2]int64{{0, M - 1}}},
		{"multi-extent-over-8mib", 10 * M, [][2]int64{
			{0, 4096}, {2 * M, 100000}, {5 * M, 8192}, {9*M + 7, 12345},
		}},
		{"many-small-extents", 4 * M, [][2]int64{
			{10, 1}, {4096, 7}, {M, 1}, {M + 1, 1}, {2 * M, 300000}, {4*M - 1, 1},
		}},
	}
}

// buildIndexedSource writes tc's layout to a file under dir, with regions
// filled from a seeded PRNG (so the content compresses realistically instead
// of trivially like all-zero data would) and returns the whole logical
// content (holes as zero bytes, exactly what a restore must reproduce).
func buildIndexedSource(t *testing.T, dir string, tc indexedCase, seed int64) (path string, want []byte) {
	t.Helper()
	path = filepath.Join(dir, tc.name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(tc.size); err != nil {
		t.Fatal(err)
	}
	want = make([]byte, tc.size)
	r := rand.New(rand.NewSource(seed)) //nolint:gosec // test fixture, not a secret.
	for _, reg := range tc.regions {
		off, length := reg[0], reg[1]
		buf := make([]byte, length)
		r.Read(buf) //nolint:errcheck,gosec
		if _, err := f.WriteAt(buf, off); err != nil {
			t.Fatal(err)
		}
		copy(want[off:off+length], buf)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	return path, want
}

// TestIndexedRoundTrip builds the real sparse-extent object and lazy-restore
// index (writeSparseZstdIndexed, the engine behind SendFileIndexed) for every
// case in indexedRoundTripCases, across every frame size and worker count
// spec section T asks for, parses the index, and reads the whole file and
// many random windows of it back through lazysnapshot.NewReaderAt, checking
// every byte against the source.
func TestIndexedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	frameSizes := []int64{1 << 20, 2 << 20, 8 << 20}
	workerCounts := []int{1, 4}

	for seed, tc := range indexedRoundTripCases() {
		path, want := buildIndexedSource(t, dir, tc, int64(seed)+100)
		for _, frameSize := range frameSizes {
			for _, workers := range workerCounts {
				t.Run(fmt.Sprintf("%s/frame=%d/workers=%d", tc.name, frameSize, workers), func(t *testing.T) {
					src, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					defer src.Close()

					var obj bytes.Buffer
					b := &lazysnapshot.IndexBuilder{}
					logical, _, err := writeSparseZstdIndexed(context.Background(), &obj, src, workers, frameSize, b)
					if err != nil {
						t.Fatalf("writeSparseZstdIndexed: %v", err)
					}
					if logical != tc.size {
						t.Fatalf("logical size = %d, want %d", logical, tc.size)
					}
					indexBytes, digest, err := b.Marshal()
					if err != nil {
						t.Fatalf("Marshal: %v", err)
					}

					idx, err := lazysnapshot.ParseIndex(indexBytes, digest)
					if err != nil {
						t.Fatalf("ParseIndex: %v", err)
					}
					if idx.LogicalSize != tc.size {
						t.Fatalf("idx.LogicalSize = %d, want %d", idx.LogicalSize, tc.size)
					}

					r := lazysnapshot.NewReaderAt(idx, bufFetcher{data: obj.Bytes()}, "obj", lazysnapshot.ReaderOptions{})
					defer r.Close()

					checkWholeAndRandomReads(t, r, want)
				})
			}
		}
	}
}

// checkWholeAndRandomReads reads all of want back through r in one call, then
// a batch of random (offset, length) windows including ones that run past
// EOF, and fails on any mismatch or unexpected error.
func checkWholeAndRandomReads(t *testing.T, r *lazysnapshot.ReaderAt, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	n, err := r.ReadAt(got, 0)
	if len(want) == 0 {
		if err != nil && err != io.EOF {
			t.Fatalf("ReadAt(empty) error = %v", err)
		}
	} else if err != nil {
		t.Fatalf("ReadAt(whole file): %v (n=%d)", err, n)
	}
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("whole-file ReadAt mismatch (n=%d, want %d)", n, len(want))
	}

	rnd := rand.New(rand.NewSource(42)) //nolint:gosec // test fixture.
	for i := 0; i < 200 && len(want) > 0; i++ {
		off := rnd.Int63n(int64(len(want)) + 8)
		length := rnd.Intn(min(len(want)+8, 1<<20))
		buf := make([]byte, length)
		n, err := r.ReadAt(buf, off)
		wantEOF := off+int64(length) > int64(len(want))
		if wantEOF {
			if err != io.EOF && !(off >= int64(len(want)) && length == 0) {
				t.Fatalf("ReadAt(off=%d,len=%d): err = %v, want io.EOF", off, length, err)
			}
		} else if err != nil {
			t.Fatalf("ReadAt(off=%d,len=%d): %v", off, length, err)
		}
		end := min(off+int64(n), int64(len(want)))
		start := min(off, int64(len(want)))
		if !bytes.Equal(buf[:n], want[start:end]) {
			t.Fatalf("ReadAt(off=%d,len=%d) mismatch", off, length)
		}
	}
}
