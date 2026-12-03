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
	"errors"
	"math/rand"
	"testing"
)

// threeFrameFixture is a 3-frame, 192 KiB fixture shared by the corruption
// tests below: enough frames to flip, swap and truncate meaningfully, small
// enough to keep the tests fast. want is the logical (decompressed) content
// the object encodes.
func threeFrameFixture(t *testing.T) (obj []byte, idxBytes []byte, digest [32]byte, idx *Index, want []byte) {
	t.Helper()
	r := rand.New(rand.NewSource(1)) //nolint:gosec // test fixture, not a secret.
	chunks := make([][]byte, 3)
	for i := range chunks {
		chunks[i] = make([]byte, 64<<10)
		r.Read(chunks[i]) //nolint:errcheck,gosec
		want = append(want, chunks[i]...)
	}
	obj, idxBytes, digest, idx = buildPlainFixture(t, chunks)
	return obj, idxBytes, digest, idx, want
}

// TestParseIndexWrongWantDigest checks that ParseIndex rejects a well-formed
// index whose bytes don't hash to the caller-supplied want (S3: the index
// digest must come from the manifest, not be trusted from the object store).
func TestParseIndexWrongWantDigest(t *testing.T) {
	_, idxBytes, digest, _, _ := threeFrameFixture(t)
	wrong := digest
	wrong[0] ^= 0xFF
	if _, err := ParseIndex(idxBytes, wrong); err == nil {
		t.Fatal("ParseIndex accepted the wrong want digest")
	}
	// The right one still works, so the fixture itself isn't broken.
	if _, err := ParseIndex(idxBytes, digest); err != nil {
		t.Fatalf("ParseIndex with the correct digest: %v", err)
	}
}

// TestParseIndexRejectsTrailerTamper flips a byte in the trailer itself
// (recomputing want to match, as an attacker controlling storage could) and
// checks ParseIndex still rejects it: the trailer must match its own body,
// not just whatever want says about the whole buffer.
func TestParseIndexRejectsTrailerTamper(t *testing.T) {
	_, idxBytes, _, _, _ := threeFrameFixture(t)
	tampered := bytes.Clone(idxBytes)
	tampered[len(tampered)-1] ^= 0xFF
	digest := sha256.Sum256(tampered) // what an attacker presenting this blob would need want to be.
	if _, err := ParseIndex(tampered, digest); err == nil {
		t.Fatal("ParseIndex accepted a tampered trailer")
	}
}

// TestParseIndexRejectsFieldTamper flips one byte in each structural region
// of the index (after the trailer, which is covered above), re-signs the
// whole buffer as an attacker who controls the full pipeline would, and
// checks the tamper never survives both ParseIndex and a real read: either
// ParseIndex's own consistency checks (sums, extent formula, bounds) reject
// it outright, or — the only bytes those checks cannot see are a frame's
// opaque SHA-256 — ParseIndex accepts it but reading the real object through
// it fails frame verification instead of returning the original data.
func TestParseIndexRejectsFieldTamper(t *testing.T) {
	obj, idxBytes, _, _, want := threeFrameFixture(t)
	for i := 0; i < len(idxBytes)-trailerSize; i++ {
		tampered := bytes.Clone(idxBytes)
		tampered[i] ^= 0xFF
		signed, digest := resign(tampered)
		idx, err := ParseIndex(signed, digest)
		if err != nil {
			continue // rejected outright: the common, and expected, case.
		}
		r := NewReaderAt(idx, fixtureFetcher{data: obj}, "obj", ReaderOptions{Retries: 1})
		buf := make([]byte, idx.LogicalSize)
		n, rerr := r.ReadAt(buf, 0)
		r.Close()
		if rerr == nil && int64(n) == int64(len(want)) && bytes.Equal(buf[:n], want) {
			t.Fatalf("byte %d: ParseIndex accepted a tamper AND ReadAt returned the original data unaffected by it", i)
		}
	}
}

// TestParseIndexRejectsTruncation checks every truncation length is
// rejected, not just ones that happen to corrupt a field ParseIndex checks:
// a short buffer must never partially parse.
func TestParseIndexRejectsTruncation(t *testing.T) {
	_, idxBytes, _, _, _ := threeFrameFixture(t)
	for n := 0; n < len(idxBytes); n++ {
		truncated := idxBytes[:n]
		digest := sha256.Sum256(truncated)
		if idx, err := ParseIndex(truncated, digest); err == nil {
			t.Fatalf("ParseIndex accepted a %d/%d-byte truncation (got %+v)", n, len(idxBytes), idx)
		}
	}
}

// TestParseIndexRejectsTrailingGarbage checks appended bytes past a
// correctly-trailed index are rejected (verify-then-parse must not silently
// ignore extra data after the declared tables).
func TestParseIndexRejectsTrailingGarbage(t *testing.T) {
	_, idxBytes, _, _, _ := threeFrameFixture(t)
	padded := append(bytes.Clone(idxBytes), 0, 1, 2, 3)
	digest := sha256.Sum256(padded)
	if _, err := ParseIndex(padded, digest); err == nil {
		t.Fatal("ParseIndex accepted trailing garbage after a valid index")
	}
}

// TestParseIndexRejectsOversized checks the MaxIndexBytes bound is enforced
// before anything about the (huge, otherwise-all-zero) buffer is parsed.
func TestParseIndexRejectsOversized(t *testing.T) {
	b := make([]byte, MaxIndexBytes+1)
	digest := sha256.Sum256(b)
	if idx, err := ParseIndex(b, digest); err == nil {
		t.Fatalf("ParseIndex accepted a %d-byte index (max %d), got %+v", len(b), MaxIndexBytes, idx)
	}
}

// TestReaderAtDetectsFlippedFrameByte is S3's flipped-byte-in-a-frame case:
// the object (not the index) is corrupted, so ParseIndex succeeds but
// ReadAt must fail closed with ErrFrameDigest and return no data.
func TestReaderAtDetectsFlippedFrameByte(t *testing.T) {
	obj, _, _, idx, _ := threeFrameFixture(t)
	corrupt := bytes.Clone(obj)
	corrupt[idx.Frames[1].CompOff+3] ^= 0xFF // inside frame 1's compressed bytes.

	r := NewReaderAt(idx, fixtureFetcher{data: corrupt}, "obj", ReaderOptions{})
	defer r.Close()
	buf := make([]byte, idx.LogicalSize)
	n, err := r.ReadAt(buf, 0)
	if !errors.Is(err, ErrFrameDigest) {
		t.Fatalf("ReadAt error = %v, want ErrFrameDigest", err)
	}
	if n != 0 {
		t.Fatalf("ReadAt returned %d bytes on a digest failure, want 0", n)
	}
	if st := r.Stats(); st.DigestFailures == 0 {
		t.Error("Stats().DigestFailures == 0 after a digest failure")
	}
}

// TestReaderAtDetectsSwappedFrames swaps two equal-length frames' compressed
// bytes in the object: each frame's bytes no longer match its own recorded
// SHA-256, so this must also fail closed (S3).
func TestReaderAtDetectsSwappedFrames(t *testing.T) {
	r := rand.New(rand.NewSource(2)) //nolint:gosec // test fixture.
	a, b := make([]byte, 32<<10), make([]byte, 32<<10)
	r.Read(a) //nolint:errcheck,gosec
	r.Read(b) //nolint:errcheck,gosec
	obj, _, _, idx := buildPlainFixture(t, [][]byte{a, b})
	if idx.Frames[0].CompLen != idx.Frames[1].CompLen {
		t.Fatalf("frames are not equal length (%d vs %d); swap would change the object size and the test would be checking something else",
			idx.Frames[0].CompLen, idx.Frames[1].CompLen)
	}

	corrupt := bytes.Clone(obj)
	f0, f1 := idx.Frames[0], idx.Frames[1]
	copy(corrupt[f0.CompOff:f0.CompOff+int64(f0.CompLen)], obj[f1.CompOff:f1.CompOff+int64(f1.CompLen)])
	copy(corrupt[f1.CompOff:f1.CompOff+int64(f1.CompLen)], obj[f0.CompOff:f0.CompOff+int64(f0.CompLen)])

	readerAt := NewReaderAt(idx, fixtureFetcher{data: corrupt}, "obj", ReaderOptions{})
	defer readerAt.Close()
	buf := make([]byte, idx.LogicalSize)
	n, err := readerAt.ReadAt(buf, 0)
	if !errors.Is(err, ErrFrameDigest) {
		t.Fatalf("ReadAt error = %v, want ErrFrameDigest", err)
	}
	if n != 0 {
		t.Fatalf("ReadAt returned %d bytes after a frame swap, want 0", n)
	}
}

// TestReaderAtDetectsTruncatedObject checks a reader over an object shorter
// than the index declares fails (the backend returns a short/absent range)
// instead of returning zeros or a partial read for the missing tail.
func TestReaderAtDetectsTruncatedObject(t *testing.T) {
	obj, _, _, idx, _ := threeFrameFixture(t)
	truncated := obj[:len(obj)-10] // cuts into the last frame.

	r := NewReaderAt(idx, fixtureFetcher{data: truncated}, "obj", ReaderOptions{Retries: 1})
	defer r.Close()
	buf := make([]byte, idx.LogicalSize)
	n, err := r.ReadAt(buf, 0)
	if err == nil {
		t.Fatal("ReadAt over a truncated object succeeded, want an error")
	}
	if n != 0 {
		t.Fatalf("ReadAt returned %d bytes over a truncated object, want 0", n)
	}
}

// TestReaderAtDecodedLengthMismatch builds a technically-valid-looking index
// whose declared streamLen for a frame doesn't match what the frame actually
// decodes to, and checks ReadAt reports ErrFrameLength rather than trusting
// the index's length claim over the decoder's.
func TestReaderAtDecodedLengthMismatch(t *testing.T) {
	obj, _, _, idx, _ := threeFrameFixture(t)
	// Lie about frame 0's streamLen in the already-parsed Index directly
	// (bypassing ParseIndex, which would itself reject the inconsistent sum
	// — see TestParseIndexRejectsFieldTamper — so this isolates ReadAt's own
	// decoded-length check instead of re-testing ParseIndex).
	tamperedIdx := *idx
	tamperedIdx.Frames = append([]Frame(nil), idx.Frames...)
	tamperedIdx.Frames[0].StreamLen += 1

	r := NewReaderAt(&tamperedIdx, fixtureFetcher{data: obj}, "obj", ReaderOptions{})
	defer r.Close()
	buf := make([]byte, tamperedIdx.Frames[0].StreamLen)
	n, err := r.ReadAt(buf, 0)
	if !errors.Is(err, ErrFrameLength) {
		t.Fatalf("ReadAt error = %v, want ErrFrameLength", err)
	}
	if n != 0 {
		t.Fatalf("ReadAt returned %d bytes on a length mismatch, want 0", n)
	}
}
