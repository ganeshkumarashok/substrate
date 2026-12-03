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
	"testing"

	"github.com/klauspost/compress/zstd"
)

// buildPlainFixture compresses chunks as independent frames (LayoutPlain: no
// sparse header, one extent spanning the whole file), appends them in order
// into an object, and returns the object bytes alongside the marshalled
// index and its parsed form. Each chunk becomes exactly one frame, so tests
// can corrupt or reorder specific frames by index.
func buildPlainFixture(t *testing.T, chunks [][]byte) (obj []byte, idxBytes []byte, digest [32]byte, idx *Index) {
	t.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	b := &IndexBuilder{}
	var object bytes.Buffer
	var logicalSize int64
	for _, c := range chunks {
		comp := enc.EncodeAll(c, nil)
		sum := sha256.Sum256(comp)
		if err := b.AddFrame(len(comp), len(c), sum); err != nil {
			t.Fatalf("AddFrame: %v", err)
		}
		object.Write(comp)
		logicalSize += int64(len(c))
	}
	if err := b.SetPlain(logicalSize); err != nil {
		t.Fatalf("SetPlain: %v", err)
	}
	idxBytes, digest, err = b.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	idx, err = ParseIndex(idxBytes, digest)
	if err != nil {
		t.Fatalf("ParseIndex of freshly built fixture: %v", err)
	}
	return object.Bytes(), idxBytes, digest, idx
}

// resign recomputes b's trailer and returns the whole-buffer digest a caller
// who controls the whole index (not just the object) would present as want,
// so a test can check that ParseIndex's structural checks catch a tampered
// field even when the trailer and outer digest were recomputed to match it.
func resign(b []byte) ([]byte, [32]byte) {
	body := b[:len(b)-trailerSize]
	trailer := sha256.Sum256(body)
	out := append(append([]byte(nil), body...), trailer[:]...)
	return out, sha256.Sum256(out)
}

// fixtureFetcher serves ranges of an in-memory object and errors on any
// out-of-bounds request, so a truncated-object test fails the way a real
// backend would (a short or missing range), not with a silent short read.
type fixtureFetcher struct{ data []byte }

func (f fixtureFetcher) FetchRange(_ context.Context, _ string, off int64, dst []byte) error {
	if off < 0 || off > int64(len(f.data)) || int64(len(f.data))-off < int64(len(dst)) {
		return fmt.Errorf("range %d+%d out of bounds (object is %d bytes)", off, len(dst), len(f.data))
	}
	copy(dst, f.data[off:off+int64(len(dst))])
	return nil
}
