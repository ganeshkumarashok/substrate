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
	"testing"
)

// TestIndexLengthMatchesMarshalledSize checks the happy path against a real
// built index (buildPlainFixture, several frames): the length IndexLength
// computes from just the header must equal the whole marshalled index's
// actual length. (A real sparse-layout index, built by
// pkg/objectstorage.SendFileIndexed, is covered end to end by this
// package's gofer client callers rather than here, since pkg/lazysnapshot
// cannot import pkg/objectstorage's sparse writer without an import cycle;
// IndexLength itself reads frameCount/extentCount at fixed byte offsets
// that do not depend on layout, so this fixture already exercises its real
// logic.)
func TestIndexLengthMatchesMarshalledSize(t *testing.T) {
	_, idxBytes, _, _ := buildPlainFixture(t, [][]byte{
		bytes.Repeat([]byte{1}, 1000), bytes.Repeat([]byte{2}, 2000), bytes.Repeat([]byte{3}, 10),
	})
	got, err := IndexLength(idxBytes[:HeaderBytes])
	if err != nil {
		t.Fatalf("IndexLength: %v", err)
	}
	if got != int64(len(idxBytes)) {
		t.Errorf("IndexLength = %d, want %d (the real marshalled length)", got, len(idxBytes))
	}
}

// TestIndexLengthAcceptsMoreThanTheHeader checks that IndexLength only looks
// at the first HeaderBytes bytes, ignoring (and not requiring the absence
// of) anything past them — a caller like remote.go's fetchAndParseIndex may
// have the whole object in hand already in some path and still wants the
// same answer.
func TestIndexLengthAcceptsMoreThanTheHeader(t *testing.T) {
	_, idxBytes, _, _ := buildPlainFixture(t, [][]byte{bytes.Repeat([]byte{7}, 500)})
	got, err := IndexLength(idxBytes) // the whole index, not just the header
	if err != nil {
		t.Fatalf("IndexLength: %v", err)
	}
	if got != int64(len(idxBytes)) {
		t.Errorf("IndexLength = %d, want %d", got, len(idxBytes))
	}
}

// TestIndexLengthTruncatedHeader checks that a header shorter than
// HeaderBytes is an error, not a short read or a wrong answer.
func TestIndexLengthTruncatedHeader(t *testing.T) {
	_, idxBytes, _, _ := buildPlainFixture(t, [][]byte{bytes.Repeat([]byte{7}, 500)})
	for _, n := range []int{0, 1, HeaderBytes - 1} {
		if _, err := IndexLength(idxBytes[:n]); err == nil {
			t.Errorf("IndexLength(%d bytes) = nil error, want one (need %d)", n, HeaderBytes)
		}
	}
}

// TestIndexLengthRejectsOversizedCounts checks that an adversarial
// frameCount/extentCount — either individually over ParseIndex's own bounds,
// or one that would make the computed total exceed MaxIndexBytes — is an
// error, never a length this function hands back for a caller to size an
// allocation or a fetch from.
func TestIndexLengthRejectsOversizedCounts(t *testing.T) {
	_, idxBytes, _, _ := buildPlainFixture(t, [][]byte{bytes.Repeat([]byte{7}, 500)})
	header := append([]byte(nil), idxBytes[:HeaderBytes]...)

	t.Run("frameCount over MaxFrameCount", func(t *testing.T) {
		h := append([]byte(nil), header...)
		putU32(h[headerSize-8:headerSize-4], MaxFrameCount+1)
		if _, err := IndexLength(h); err == nil {
			t.Error("IndexLength with frameCount over MaxFrameCount = nil error, want one")
		}
	})
	t.Run("extentCount over MaxExtentCount", func(t *testing.T) {
		h := append([]byte(nil), header...)
		putU32(h[headerSize-4:headerSize], MaxExtentCount+1)
		if _, err := IndexLength(h); err == nil {
			t.Error("IndexLength with extentCount over MaxExtentCount = nil error, want one")
		}
	})
	t.Run("total over MaxIndexBytes", func(t *testing.T) {
		h := append([]byte(nil), header...)
		// Individually in bounds, but frames*frameEntrySize alone exceeds
		// MaxIndexBytes.
		putU32(h[headerSize-8:headerSize-4], MaxFrameCount)
		putU32(h[headerSize-4:headerSize], 0)
		if _, err := IndexLength(h); err == nil {
			t.Error("IndexLength with a total over MaxIndexBytes = nil error, want one")
		}
	})
}

// putU32 writes v as little-endian into dst, which must be exactly 4 bytes;
// a small helper so the tests above can poke a specific header field without
// re-deriving its byte offset inline more than once.
func putU32(dst []byte, v uint32) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}
