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
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// realisticMemoryLikeFile writes a size-byte file of 4 KiB pages cycling
// through zero (free RAM), pseudo-random (freshly touched, incompressible)
// and repeated text (a guest's own redundant data, e.g. a runtime's
// boilerplate structures) — the mix the frame-size decision (spec section T)
// is meant to be made against, not a uniform or trivially compressible
// fixture. See TestZstdFastestMatchDistance for why this (and real memory
// images in general) shows almost no 1 MiB vs 8 MiB difference: the repeats
// here are each within a few pages of their last occurrence, well inside the
// production encoder's much-shorter-than-1-MiB effective match distance, so
// neither frame size has an advantage finding them.
func realisticMemoryLikeFile(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	const page = 4096
	r := rand.New(rand.NewSource(1234)) //nolint:gosec // synthetic benchmark fixture.
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog; "), page/40+1)
	buf := make([]byte, page)
	for off := int64(0); off < size; off += page {
		n := min(int64(page), size-off)
		switch (off / page) % 3 {
		case 0:
			continue // zero page: a hole, never written (SEEK_HOLE skips it).
		case 1:
			r.Read(buf[:n]) //nolint:errcheck,gosec
		case 2:
			copy(buf[:n], text[:n])
		}
		if _, err := f.WriteAt(buf[:n], off); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// TestCompressionRatioByFrameSize reports writeSparseZstdIndexed's compressed
// size at 1 MiB, 2 MiB and 8 MiB frames over a realistic-memory-like input
// (spec section T: mixed zero pages, random pages, repeated text), through
// the real production write path and encoder settings (zstd.SpeedFastest,
// see newChunkEncoderSized) — not an idealized one.
//
// Measured result (see TestZstdFastestLongDistanceMatch for why): 1 MiB and
// 8 MiB frames compress this input to within 0.03% of each other. Cutting
// independent zstd frames only gives up matches that would have crossed a
// frame boundary in a single unbroken stream, and at zstd.SpeedFastest's
// match-finder, that cost is already negligible for 1 MiB frames on mixed
// memory-like content: the encoder is not reliably finding long-distance
// matches at that range in the first place, frame boundary or not. So this
// measurement does not support choosing a larger frame size for compression
// ratio; the 1 MiB default should be, and is, driven by demand-fetch
// granularity and latency instead (see BenchmarkReaderAtThroughput in
// pkg/lazysnapshot).
func TestCompressionRatioByFrameSize(t *testing.T) {
	const size = 64 << 20
	dir := t.TempDir()
	path := filepath.Join(dir, "memory-like")
	realisticMemoryLikeFile(t, path, size)

	results := map[int64]int64{}
	for _, frameSize := range []int64{1 << 20, 2 << 20, 8 << 20} {
		src, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var obj bytes.Buffer
		b := &lazysnapshot.IndexBuilder{}
		_, populated, err := writeSparseZstdIndexed(context.Background(), &obj, src, 1, frameSize, b)
		src.Close()
		if err != nil {
			t.Fatalf("frame=%d: writeSparseZstdIndexed: %v", frameSize, err)
		}
		results[frameSize] = int64(obj.Len())
		ratio := float64(populated) / float64(obj.Len())
		t.Logf("frame=%4d KiB: populated=%d compressed=%d ratio=%.3f:1 (%.1f%% of populated)",
			frameSize>>10, populated, obj.Len(), ratio, 100*float64(obj.Len())/float64(populated))
	}

	r1, r8 := results[1<<20], results[8<<20]
	t.Logf("1 MiB vs 8 MiB frames: %d vs %d compressed bytes (%.2f%% smaller at 8 MiB)",
		r1, r8, 100*(1-float64(r8)/float64(r1)))
}

// TestZstdFastestLongDistanceMatch is supporting evidence for
// TestCompressionRatioByFrameSize's near-zero 1 MiB vs 8 MiB difference. For
// each gap size it compresses [block][incompressible filler of gap
// bytes][the same block again] over several independent fillers, using the
// exact encoder settings newChunkEncoderSized uses in production
// (zstd.SpeedFastest, with an 8 MiB window — at least as generous as either
// frame size under test), and reports what fraction of trials still find the
// second block a match of the first.
//
// The result (logged, not asserted on: this is diagnostic, not a correctness
// check) is not a clean "found below X, lost above X" curve — e.g. in one
// run gaps of 8 and 32 KiB found the repeat in 0/6 trials while a 128 KiB gap
// found it in 6/6 — because zstd.SpeedFastest's single fast hash table makes
// finding a long-distance match a function of hash collisions along the way,
// not just distance. What it does consistently show is that finding a
// repeat is already unreliable at gaps far smaller than 1 MiB, the smaller
// of the two frame sizes under test. That is why
// TestCompressionRatioByFrameSize measures almost no difference between 1
// and 8 MiB frames: SpeedFastest is already leaving same-frame long-distance
// matches on the table well short of a 1 MiB frame's own size, so cutting
// the stream into independent frames at 1 MiB vs 8 MiB forfeits very little
// that a single unbroken stream would have kept. The frame-size choice is
// free to be made on demand-fetch granularity and latency instead (see
// BenchmarkReaderAtThroughput in pkg/lazysnapshot), not on compression ratio.
func TestZstdFastestLongDistanceMatch(t *testing.T) {
	const (
		block  = 4 << 10
		trials = 6
	)
	resident := make([]byte, block)
	rand.New(rand.NewSource(99)).Read(resident) //nolint:gosec // fixed-once synthetic fixture.

	for _, gap := range []int{0, 1 << 10, 8 << 10, 32 << 10, 128 << 10, 256 << 10, 1 << 20} {
		found := 0
		for trial := 0; trial < trials; trial++ {
			filler := make([]byte, gap)
			rand.New(rand.NewSource(int64(9000 + trial*7919 + gap))).Read(filler) //nolint:gosec // synthetic fixture.
			buf := append(append(append([]byte{}, resident...), filler...), resident...)

			enc := newChunkEncoderSized(parZstdChunk)
			comp := enc.EncodeAll(buf, nil)
			enc.Close()

			// A found match re-encodes the second block as a few
			// back-reference bytes; an unfound one costs it close to in
			// full. Split the difference as the per-trial threshold.
			if len(comp) < len(buf)-block/2 {
				found++
			}
		}
		t.Logf("gap=%7d B: repeat found in %d/%d trials", gap, found, trials)
	}
}
