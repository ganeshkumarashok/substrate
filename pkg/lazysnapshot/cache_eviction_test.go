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
	"math/rand"
	"sync"
	"testing"
)

// manyFramesFixture builds a plain-layout fixture of n frames of size each,
// with distinguishable content per frame so a misattributed copy (wrong
// frame's bytes landing at the wrong offset) shows up as a mismatch, not just
// a cache miss.
func manyFramesFixture(t *testing.T, n, size int) (obj []byte, idx *Index, want []byte) {
	t.Helper()
	chunks := make([][]byte, n)
	for i := range chunks {
		chunks[i] = bytes.Repeat([]byte{byte(i), byte(i >> 8)}, size/2)
		want = append(want, chunks[i]...)
	}
	obj, _, _, idx = buildPlainFixture(t, chunks)
	return obj, idx, want
}

// TestReadAtSingleCallFrameSetExceedsCacheBytes is the single-threaded half of
// the cache-eviction bug (reader.go's ensureFrames/fill split): a single
// ReadAt whose own needed-frame set, decoded sequentially inside one
// ensureFrames call, already exceeds CacheBytes used to make frameCache.put's
// LRU eviction throw away frames that very call had just fetched and
// verified, before fill() could read them back out — a spurious hard error
// ("frame N missing from cache") for an entirely valid, uncorrupted object,
// with zero concurrency involved. Needs no corruption, no concurrency: a
// small CacheBytes relative to the read is reproduction enough.
func TestReadAtSingleCallFrameSetExceedsCacheBytes(t *testing.T) {
	const frames, frameSize = 100, 64 << 10 // 6.25 MiB total, well over the cache below.
	obj, idx, want := manyFramesFixture(t, frames, frameSize)

	r := NewReaderAt(idx, fixtureFetcher{data: obj}, "obj", ReaderOptions{
		CacheBytes:    10 * frameSize, // far smaller than the 100-frame read below.
		MaxFetchBytes: frameSize,      // one frame per fetch, so every frame is a separate cache.put.
	})
	defer r.Close()

	buf := make([]byte, idx.LogicalSize)
	n, err := r.ReadAt(buf, 0)
	if err != nil {
		t.Fatalf("ReadAt of a %d-frame object with a %d-frame cache budget: %v (n=%d)", frames, 10, err, n)
	}
	if !bytes.Equal(buf, want) {
		t.Fatal("ReadAt returned the wrong bytes")
	}
}

// TestReadAtConcurrentExceedsCacheBytes is the concurrent half: the spec
// requires ReadAt to be safe under concurrent callers (section 2, "singleflight
// per frame; concurrent ReadAt safe"), and gVisor's async page loader wraps the
// reader exactly that way (stateio.NewIOReader(r, 4 MiB, 1024, 16), spec
// section 4). With many goroutines issuing overlapping random ReadAt calls
// against a cache budget smaller than their combined working set, one
// goroutine's cache.put can evict frames a different goroutine's ensureFrames
// just verified, moments before that goroutine's fill() runs. Every call must
// still either return the exact correct bytes or a real error — never the
// internal "missing from cache" failure for data that was in fact fetched and
// verified correctly.
func TestReadAtConcurrentExceedsCacheBytes(t *testing.T) {
	const frames, frameSize = 40, 32 << 10 // 1.25 MiB total.
	obj, idx, want := manyFramesFixture(t, frames, frameSize)

	r := NewReaderAt(idx, fixtureFetcher{data: obj}, "obj", ReaderOptions{
		CacheBytes:    8 * frameSize, // far smaller than the 40-frame working set every goroutine shares.
		MaxFetchBytes: 4 * frameSize,
	})
	defer r.Close()

	const goroutines, callsEach = 32, 40
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*callsEach)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rnd := rand.New(rand.NewSource(seed)) //nolint:gosec // test randomness, not a secret.
			for c := 0; c < callsEach; c++ {
				off := rnd.Int63n(idx.LogicalSize)
				length := int(rnd.Int63n(idx.LogicalSize-off)) + 1
				buf := make([]byte, length)
				n, err := r.ReadAt(buf, off)
				if err != nil {
					errs <- err
					continue
				}
				if n != length || !bytes.Equal(buf, want[off:off+int64(length)]) {
					errs <- err
				}
			}
		}(int64(g))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ReadAt failed under a cache budget smaller than the working set: %v", err)
		}
		t.Fatal("concurrent ReadAt returned wrong bytes under a cache budget smaller than the working set")
	}
}
