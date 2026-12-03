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

package lazysnapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// realisticMemoryLikeData returns size bytes of 4 KiB pages cycling through
// zero (free RAM), pseudo-random (touched, incompressible) and repeated text
// (a guest's own redundant data), the mix the frame-size decision (spec
// section T) is meant to be made against, not a uniform or trivially
// compressible fixture.
func realisticMemoryLikeData(size int64) []byte {
	const page = 4096
	data := make([]byte, size)
	r := rand.New(rand.NewSource(1234)) //nolint:gosec // synthetic benchmark fixture.
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog; "), page/40+1)
	for off := int64(0); off < size; off += page {
		n := min(int64(page), size-off)
		switch (off / page) % 3 {
		case 0: // zero page: data is already zeroed.
		case 1:
			r.Read(data[off : off+n]) //nolint:errcheck,gosec
		case 2:
			copy(data[off:off+n], text[:n])
		}
	}
	return data
}

// chunksOf splits data into frameSize pieces (the last one short), the way
// pkg/objectstorage's parZstd cuts a stream into frames.
func chunksOf(data []byte, frameSize int64) [][]byte {
	var chunks [][]byte
	for off := int64(0); off < int64(len(data)); off += frameSize {
		end := min(off+frameSize, int64(len(data)))
		chunks = append(chunks, data[off:end])
	}
	return chunks
}

// encodeFramed independently zstd-compresses each chunk as its own
// single-segment frame (matching pkg/objectstorage's parZstd framing) and
// builds the matching LayoutPlain index, returning the object bytes and the
// parsed index ready for NewReaderAt.
func encodeFramed(tb testing.TB, chunks [][]byte) (obj []byte, idx *Index) {
	tb.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithSingleSegment(true))
	if err != nil {
		tb.Fatal(err)
	}
	defer enc.Close()

	b := &IndexBuilder{}
	var object bytes.Buffer
	var logicalSize int64
	for _, c := range chunks {
		comp := enc.EncodeAll(c, nil)
		sum := sha256.Sum256(comp)
		if err := b.AddFrame(len(comp), len(c), sum); err != nil {
			tb.Fatal(err)
		}
		object.Write(comp)
		logicalSize += int64(len(c))
	}
	if err := b.SetPlain(logicalSize); err != nil {
		tb.Fatal(err)
	}
	idxBytes, digest, err := b.Marshal()
	if err != nil {
		tb.Fatal(err)
	}
	idx, err = ParseIndex(idxBytes, digest)
	if err != nil {
		tb.Fatal(err)
	}
	return object.Bytes(), idx
}

// benchFetcher is a RangeFetcher over an in-memory object with no simulated
// latency, so the benchmark isolates ReaderAt's own fetch/verify/decode/copy
// cost rather than a network.
type benchFetcher struct{ data []byte }

func (f benchFetcher) FetchRange(_ context.Context, _ string, off int64, dst []byte) error {
	copy(dst, f.data[off:off+int64(len(dst))])
	return nil
}

// BenchmarkReaderAtThroughput reads a realistic-memory-like 64 MiB object
// back to front through NewReaderAt, for 1 MiB and 8 MiB frames, and reports
// MB/s (via b.SetBytes): the frame-size decision trades index size and
// demand-fetch latency (smaller frames) against throughput and compression
// ratio (larger frames, see TestCompressionRatioByFrameSize).
func BenchmarkReaderAtThroughput(b *testing.B) {
	const size = 64 << 20
	data := realisticMemoryLikeData(size)
	for _, frameSize := range []int64{1 << 20, 8 << 20} {
		b.Run(fmt.Sprintf("frame=%dMiB", frameSize>>20), func(b *testing.B) {
			obj, idx := encodeFramed(b, chunksOf(data, frameSize))
			fetcher := benchFetcher{data: obj}
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := NewReaderAt(idx, fetcher, "obj", ReaderOptions{CacheBytes: size + (1 << 20)})
				buf := make([]byte, size)
				if _, err := r.ReadAt(buf, 0); err != nil {
					b.Fatal(err)
				}
				r.Close()
			}
		})
	}
}
