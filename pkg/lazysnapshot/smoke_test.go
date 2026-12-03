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
