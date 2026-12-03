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
	"crypto/sha256"
	"math/rand"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// FuzzParseIndex feeds ParseIndex adversarial bytes with no prior structure
// at all (S4): it must never panic or allocate wildly, only return an error
// for anything that isn't a byte-for-byte valid index. The seed corpus is a
// handful of real, valid indexes (so the fuzzer has something to mutate from
// rather than only ever hitting the early length/digest rejects) plus a few
// pathological lengths.
func FuzzParseIndex(f *testing.F) {
	seedFixture := func(chunks [][]byte) {
		_, idxBytes, digest, _ := buildPlainFixtureFuzz(chunks)
		f.Add(idxBytes, digest[:])
	}
	seedFixture([][]byte{{1, 2, 3}})
	seedFixture([][]byte{make([]byte, 1<<20)})
	seedFixture([][]byte{{1}, {2}, {3}, {4}})
	f.Add([]byte{}, make([]byte, 32))
	f.Add([]byte("ATEZIDX1"), make([]byte, 32))
	f.Add(make([]byte, minIndexBytes), make([]byte, 32))

	f.Fuzz(func(t *testing.T, b []byte, want []byte) {
		var w [32]byte
		copy(w[:], want)
		idx, err := ParseIndex(b, w)
		if err != nil {
			if idx != nil {
				t.Fatalf("ParseIndex returned a non-nil Index alongside an error: %+v", idx)
			}
			return
		}
		// A successful parse must still obey every bound the format
		// declares: ParseIndex is the only place that is checked, so a
		// value it accepted but outside the documented range is exactly
		// the bug this fuzz target exists to find.
		if idx.Layout != LayoutSparse && idx.Layout != LayoutPlain {
			t.Fatalf("accepted unknown layout %d", idx.Layout)
		}
		if len(idx.Frames) > MaxFrameCount {
			t.Fatalf("accepted %d frames, over MaxFrameCount", len(idx.Frames))
		}
		if len(idx.Extents) > MaxExtentCount {
			t.Fatalf("accepted %d extents, over MaxExtentCount", len(idx.Extents))
		}
		for i, fr := range idx.Frames {
			if fr.CompLen == 0 || fr.CompLen > MaxFrameComp {
				t.Fatalf("frame %d compLen %d out of range", i, fr.CompLen)
			}
			if fr.StreamLen == 0 || fr.StreamLen > MaxFrameStream {
				t.Fatalf("frame %d streamLen %d out of range", i, fr.StreamLen)
			}
		}
		for i, e := range idx.Extents {
			if e.Length <= 0 {
				t.Fatalf("extent %d has non-positive length %d", i, e.Length)
			}
			if e.FileOff < 0 || e.FileOff+e.Length > idx.LogicalSize {
				t.Fatalf("extent %d (%d+%d) outside [0, %d)", i, e.FileOff, e.Length, idx.LogicalSize)
			}
		}
	})
}

// FuzzReaderAt fuzzes ReadAt over a small, valid, multi-frame object with an
// adversarial *object* (the fuzzer-controlled bytes a backend would have
// served) and adversarial (offset, length) pairs. The index itself stays
// valid and fixed per run (reusing the construction FuzzParseIndex already
// stresses on its own); what this target checks is that a corrupted object
// is always either rejected or decoded exactly — never a panic, never data
// that doesn't match a frame's verified SHA-256 (S3, S4).
func FuzzReaderAt(f *testing.F) {
	chunks := make([][]byte, 4)
	r := rand.New(rand.NewSource(99)) //nolint:gosec // seed corpus, not a secret.
	for i := range chunks {
		chunks[i] = make([]byte, 4096+i*777)
		r.Read(chunks[i]) //nolint:errcheck,gosec
	}
	obj, _, _, idx := buildPlainFixtureFuzz(chunks)

	f.Add(obj, int64(0), 100)
	f.Add(obj, int64(1), 4096)
	f.Add(obj[:len(obj)-1], int64(0), len(obj))
	f.Add([]byte{}, int64(0), 10)
	f.Add(obj, int64(-1), 10)
	f.Add(obj, idx.LogicalSize, 10)

	f.Fuzz(func(t *testing.T, object []byte, off int64, length int) {
		if length < 0 || length > 1<<20 {
			return // bound the allocation a fuzz input can force.
		}
		fetcher := fixtureFetcher{data: object}
		rdr := NewReaderAt(idx, fetcher, "obj", ReaderOptions{Retries: 1})
		defer rdr.Close()

		buf := make([]byte, length)
		n, err := rdr.ReadAt(buf, off)
		if err == nil {
			// A clean read must exactly match a correct decode of object
			// at every frame it touched: recompute independently.
			if n < 0 || n > length {
				t.Fatalf("ReadAt returned n=%d for a %d-byte buffer", n, length)
			}
			want := make([]byte, n)
			if gotN, gerr := decodeForFuzz(idx, object, off, want); gerr != nil || gotN != n || !bytes.Equal(buf[:n], want) {
				t.Fatalf("ReadAt(off=%d,len=%d) = (%d, nil), but an independent decode disagrees (independent n=%d, err=%v)",
					off, length, n, gotN, gerr)
			}
		}
	})
}

// buildPlainFixtureFuzz is buildPlainFixture without a *testing.T (fuzz seed
// construction runs during corpus setup, before a subtest exists).
func buildPlainFixtureFuzz(chunks [][]byte) (obj []byte, idxBytes []byte, digest [32]byte, idx *Index) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithSingleSegment(true))
	if err != nil {
		panic(err)
	}
	defer enc.Close()
	b := &IndexBuilder{}
	var object bytes.Buffer
	var logicalSize int64
	for _, c := range chunks {
		comp := enc.EncodeAll(c, nil)
		sum := sha256.Sum256(comp)
		if err := b.AddFrame(len(comp), len(c), sum); err != nil {
			panic(err)
		}
		object.Write(comp)
		logicalSize += int64(len(c))
	}
	if err := b.SetPlain(logicalSize); err != nil {
		panic(err)
	}
	idxBytes, digest, err = b.Marshal()
	if err != nil {
		panic(err)
	}
	idx, err = ParseIndex(idxBytes, digest)
	if err != nil {
		panic(err)
	}
	return object.Bytes(), idxBytes, digest, idx
}

// decodeForFuzz independently re-derives what ReadAt(buf[:len(dst)], off)
// should produce from object and idx, without going through ReaderAt's
// cache/coalescing machinery, as an oracle FuzzReaderAt checks ReadAt's
// answer against.
func decodeForFuzz(idx *Index, object []byte, off int64, dst []byte) (int, error) {
	if off < 0 || off >= idx.LogicalSize {
		if off == idx.LogicalSize || len(dst) == 0 {
			return 0, nil
		}
		return 0, errOutOfRange
	}
	end := off + int64(len(dst))
	if end > idx.LogicalSize {
		end = idx.LogicalSize
	}
	n := int(end - off)
	for _, e := range idx.Extents {
		a, b := off, end
		if a < e.FileOff {
			a = e.FileOff
		}
		if b > e.end() {
			b = e.end()
		}
		if a >= b {
			continue
		}
		streamPos := e.StreamOff + (a - e.FileOff)
		for pos := a; pos < b; {
			fi := frameIndexAtLinear(idx.Frames, streamPos)
			fr := idx.Frames[fi]
			compStart := idx.StreamStart + fr.CompOff
			if compStart+int64(fr.CompLen) > int64(len(object)) {
				return 0, errOutOfRange
			}
			comp := object[compStart : compStart+int64(fr.CompLen)]
			if sha256.Sum256(comp) != fr.SHA256 {
				return 0, errOutOfRange
			}
			dec, derr := fuzzDecoder.DecodeAll(comp, make([]byte, 0, fr.StreamLen))
			if derr != nil || len(dec) != int(fr.StreamLen) {
				return 0, errOutOfRange
			}
			inFrame := streamPos - fr.StreamOff
			take := b - pos
			if max := int64(fr.StreamLen) - inFrame; take > max {
				take = max
			}
			copy(dst[pos-off:pos-off+take], dec[inFrame:inFrame+take])
			pos += take
			streamPos += take
		}
	}
	return n, nil
}

// frameIndexAtLinear is decodeForFuzz's own frame lookup: a plain linear scan
// for the same frame frameIndexAt (reader.go) finds by binary search, so the
// fuzz oracle does not share the one piece of lookup logic most likely to
// have an off-by-one with the production code it is meant to be checking. Any
// streamOff decodeForFuzz calls this with is inside [0, StreamSize) (every
// caller derives it from a verified extent), so, like frameIndexAt, it always
// finds a frame and never returns len(frames).
func frameIndexAtLinear(frames []Frame, streamOff int64) int {
	for i, f := range frames {
		if f.StreamOff+int64(f.StreamLen) > streamOff {
			return i
		}
	}
	return len(frames)
}

var errOutOfRange = errFuzzOutOfRange{}

type errFuzzOutOfRange struct{}

func (errFuzzOutOfRange) Error() string { return "lazysnapshot: fuzz oracle: out of range or corrupt" }

// fuzzDecoder is shared across decodeForFuzz calls: it is never mutated
// concurrently with itself here (fuzz targets run one case at a time per
// goroutine) and avoids spinning up a fresh zstd.Decoder per frame in a
// tight fuzzing loop.
var fuzzDecoder = func() *zstd.Decoder {
	d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxFrameStream))
	if err != nil {
		panic(err)
	}
	return d
}()
