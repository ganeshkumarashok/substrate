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
	"errors"
	"io"
	"math"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// smokeFetcher serves ranges of an in-memory object.
type smokeFetcher struct{ obj []byte }

func (s smokeFetcher) FetchRange(_ context.Context, _ string, off int64, dst []byte) error {
	n := copy(dst, s.obj[off:])
	if n != len(dst) {
		panic("short read in smoke test")
	}
	return nil
}

func TestSmokeRoundTrip(t *testing.T) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	// Build a tiny sparse object by hand: two frames, two extents.
	frame1 := []byte("hello, ")
	frame2 := []byte("world!!!")
	c1 := enc.EncodeAll(frame1, nil)
	c2 := enc.EncodeAll(frame2, nil)

	b := &IndexBuilder{}
	s1 := sha256.Sum256(c1)
	s2 := sha256.Sum256(c2)
	if err := b.AddFrame(len(c1), len(frame1), s1); err != nil {
		t.Fatal(err)
	}
	if err := b.AddFrame(len(c2), len(frame2), s2); err != nil {
		t.Fatal(err)
	}
	// Plain layout: one extent spanning the whole (hole-free) logical file,
	// backed by the two frames above back to back.
	logicalSize := int64(len(frame1) + len(frame2))
	if err := b.SetPlain(logicalSize); err != nil {
		t.Fatal(err)
	}
	data, digest, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	idx, err := ParseIndex(data, digest)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}

	obj := append(append([]byte{}, c1...), c2...)
	r := NewReaderAt(idx, smokeFetcher{obj: obj}, "obj", ReaderOptions{})
	defer r.Close()

	got := make([]byte, logicalSize)
	n, err := r.ReadAt(got, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v (n=%d)", err, n)
	}
	want := append(append([]byte{}, frame1...), frame2...)
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadAt = %q, want %q", got, want)
	}
}

type countingSmokeFetcher struct {
	obj   []byte
	calls atomic.Int64
	block chan struct{}
	enter chan struct{}
}

func (f *countingSmokeFetcher) FetchRange(ctx context.Context, _ string, off int64, dst []byte) error {
	f.calls.Add(1)
	if f.enter != nil {
		select {
		case f.enter <- struct{}{}:
		default:
		}
	}
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	copy(dst, f.obj[off:])
	return nil
}

func TestReadAtVecCoalescesAndPreservesHoles(t *testing.T) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	// Sparse stream: logicalSize=32, extent1=[4..12) "ABCDEFGH", hole=[12..20), extent2=[20..28) "12345678".
	stream := make([]byte, 0, 8+16+8+16+8+8)
	var u64 [8]byte
	putI64 := func(v int64) {
		for i := range 8 {
			u64[i] = byte(uint64(v) >> (8 * i))
		}
		stream = append(stream, u64[:]...)
	}
	putI64(32)
	putI64(4)
	putI64(8)
	stream = append(stream, "ABCDEFGH"...)
	putI64(20)
	putI64(8)
	stream = append(stream, "12345678"...)
	putI64(-1)

	mid := len(stream) / 2
	c1 := enc.EncodeAll(stream[:mid], nil)
	c2 := enc.EncodeAll(stream[mid:], nil)

	b := &IndexBuilder{}
	if err := b.AddFrame(len(c1), mid, sha256.Sum256(c1)); err != nil {
		t.Fatal(err)
	}
	if err := b.AddFrame(len(c2), len(stream)-mid, sha256.Sum256(c2)); err != nil {
		t.Fatal(err)
	}
	if err := b.SetExtents(32, []Extent{
		{FileOff: 4, Length: 8, StreamOff: 8 + 16},
		{FileOff: 20, Length: 8, StreamOff: 8 + 16 + 8 + 16},
	}); err != nil {
		t.Fatal(err)
	}
	raw, digest, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := ParseIndex(raw, digest)
	if err != nil {
		t.Fatal(err)
	}

	f := &countingSmokeFetcher{obj: append(append(make([]byte, 12), c1...), c2...)}
	r := NewReaderAt(idx, f, "pages.img.zstd", ReaderOptions{})
	defer r.Close()

	// Pre-fill destination vectors with 0xFF to verify holes are explicitly zeroed.
	v1, v2, v3, v4 := bytes.Repeat([]byte{0xff}, 8), bytes.Repeat([]byte{0xff}, 8), bytes.Repeat([]byte{0xff}, 8), bytes.Repeat([]byte{0xff}, 8)
	n, err := r.ReadAtVec(t.Context(), 0, [][]byte{v1, v2, v3, v4})
	if err != nil || n != 32 {
		t.Fatalf("ReadAtVec = (%d, %v), want (32, nil)", n, err)
	}
	if got := f.calls.Load(); got != 1 {
		t.Errorf("ReadAtVec issued %d fetches across 4 iovecs, want 1 coalesced fetch", got)
	}
	got := bytes.Join([][]byte{v1, v2, v3, v4}, nil)
	want := []byte("\x00\x00\x00\x00ABCDEFGH\x00\x00\x00\x00\x00\x00\x00\x0012345678\x00\x00\x00\x00")
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadAtVec bytes = %q, want %q", got, want)
	}
}

func TestReadAtContextNoOverflowPastMaxInt64(t *testing.T) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	// Sparse file whose LogicalSize is near math.MaxInt64, with data in its final 4 bytes.
	const logicalSize = math.MaxInt64 - 2
	const dataOff = logicalSize - 4
	stream := make([]byte, 0, 8+16+4+8)
	putI64 := func(v int64) {
		for i := range 8 {
			stream = append(stream, byte(uint64(v)>>(8*i)))
		}
	}
	putI64(logicalSize)
	putI64(dataOff)
	putI64(4)
	stream = append(stream, "TAIL"...)
	putI64(-1)
	comp := enc.EncodeAll(stream, nil)

	b := &IndexBuilder{}
	if err := b.AddFrame(len(comp), len(stream), sha256.Sum256(comp)); err != nil {
		t.Fatal(err)
	}
	if err := b.SetExtents(logicalSize, []Extent{{FileOff: dataOff, Length: 4, StreamOff: 24}}); err != nil {
		t.Fatal(err)
	}
	raw, digest, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := ParseIndex(raw, digest)
	if err != nil {
		t.Fatal(err)
	}
	f := &countingSmokeFetcher{obj: append(make([]byte, 12), comp...)}
	r := NewReaderAt(idx, f, "obj", ReaderOptions{})
	defer r.Close()

	// dataOff + 16 wraps int64; ReadAtContext must clamp cleanly and return ("TAIL", io.EOF).
	buf := make([]byte, 16)
	n, err := r.ReadAtContext(t.Context(), buf, dataOff)
	if !errors.Is(err, io.EOF) || n != 4 || string(buf[:n]) != "TAIL" {
		t.Fatalf("ReadAtContext near MaxInt64 = (%d, %q, %v), want (4, \"TAIL\", io.EOF)", n, buf[:n], err)
	}
}

func TestEnsureFramesWaitHonorsContextCancel(t *testing.T) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	plain := []byte("hello world")
	comp := enc.EncodeAll(plain, nil)
	b := &IndexBuilder{}
	if err := b.AddFrame(len(comp), len(plain), sha256.Sum256(comp)); err != nil {
		t.Fatal(err)
	}
	if err := b.SetPlain(int64(len(plain))); err != nil {
		t.Fatal(err)
	}
	raw, digest, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := ParseIndex(raw, digest)
	if err != nil {
		t.Fatal(err)
	}

	f := &countingSmokeFetcher{obj: comp, block: make(chan struct{}), enter: make(chan struct{}, 1)}
	r := NewReaderAt(idx, f, "obj", ReaderOptions{Retries: 1})
	defer r.Close()

	firstDone := make(chan error, 1)
	go func() {
		_, err := r.ReadAtContext(t.Context(), make([]byte, len(plain)), 0)
		firstDone <- err
	}()
	<-f.enter

	waitCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = r.ReadAtContext(waitCtx, make([]byte, len(plain)), 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter = %v, want context.Canceled", err)
	}
	close(f.block)
	if err := <-firstDone; err != nil {
		t.Fatalf("first reader = %v, want nil", err)
	}
}
