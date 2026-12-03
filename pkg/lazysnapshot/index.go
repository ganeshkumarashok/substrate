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

// Package lazysnapshot reads and writes the `.zidx` frame index for a lazily
// restored snapshot object (`<file>.zstd`): a table of the object's zstd
// frames and, for the sparse-extent format, the logical extents backed by
// them. ParseIndex and NewReaderAt let a restoring gofer serve an io.ReaderAt
// over the object without downloading it whole, verifying every compressed
// frame before it is decoded.
//
// This package depends on nothing but the standard library and
// github.com/klauspost/compress: it is linked into the sandbox-side gofer
// binary, where every added dependency is added attack surface.
package lazysnapshot

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
)

// Index format version 1 (see ParseIndex and IndexBuilder.Marshal):
//
//	magic  [8]  "ATEZIDX1"
//	version u32 = 1
//	layout  u32   1 = sparse, 2 = plain
//	logicalSize   i64
//	streamStart   i64   object offset of the first zstd frame (12 sparse, 0 plain)
//	objectSize    i64   total object size in bytes
//	streamSize    i64   total decompressed stream size
//	frameCount    u32
//	extentCount   u32
//	frames[frameCount]:  compLen u32 | streamLen u32 | sha256 [32]
//	extents[extentCount]: fileOff i64 | length i64 | streamOff i64
//	trailer sha256 [32] over every preceding byte
//
// All integers are little-endian. See the sparse-extent stream layout note on
// LayoutSparse for how an extent's streamOff is derived.
const (
	// indexMagic opens every index, in the clear, so a reader can reject
	// anything else before it touches the rest of the bytes.
	indexMagic = "ATEZIDX1"
	// IndexVersion is the only version ParseIndex understands.
	IndexVersion uint32 = 1

	// LayoutSparse marks an object written by the sparse-extent format
	// (see writeSparseExtents in pkg/objectstorage): the decompressed stream
	// is `totalSize:i64 | (off:i64, len:i64, data[len])* | -1:i64`, and an
	// extent's data starts at stream offset 8 + sum(16+len) over every
	// earlier extent + 16 (its own off/len header). ParseIndex re-derives
	// this and rejects an index whose declared streamOff disagrees.
	LayoutSparse uint32 = 1
	// LayoutPlain marks an object that is a plain zstd stream of the whole
	// file: no sparse header, one extent spanning [0, logicalSize) at
	// stream offset 0 (or none, if the file is empty).
	LayoutPlain uint32 = 2

	sparseStreamStart int64 = 12 // len(magic) + version
	plainStreamStart  int64 = 0

	// MaxIndexBytes bounds the whole marshalled index, before anything in
	// it is trusted enough to size an allocation from.
	MaxIndexBytes = 64 << 20
	// MaxFrameComp is the largest a single frame's compressed bytes may be:
	// the parallel upload's frame chunk (16 MiB) plus zstd's worst-case
	// expansion of incompressible input.
	MaxFrameComp = 16<<20 + 64<<10
	// MaxFrameStream is the largest a single frame may decode to.
	MaxFrameStream = 16 << 20
	// MaxFrameCount bounds how many frame table entries an index may declare.
	MaxFrameCount = 1 << 22
	// MaxExtentCount bounds how many extent table entries an index may declare.
	MaxExtentCount = 1 << 24

	frameEntrySize  = 4 + 4 + sha256.Size // compLen, streamLen, sha256
	extentEntrySize = 8 + 8 + 8           // fileOff, length, streamOff
	headerSize      = 8 + 4 + 4 + 8 + 8 + 8 + 8 + 4 + 4
	trailerSize     = sha256.Size
	minIndexBytes   = headerSize + trailerSize
)

// Extent is one populated byte range of the restored file, and where its data
// lives in the decompressed frame stream.
type Extent struct {
	// FileOff is the extent's offset in the restored (logical) file.
	FileOff int64
	// Length is the extent's size in bytes, in both the file and the stream.
	Length int64
	// StreamOff is the offset of the extent's first data byte in the
	// decompressed frame stream (not the compressed object).
	StreamOff int64
}

// end returns the extent's exclusive end offset in file space.
func (e Extent) end() int64 { return e.FileOff + e.Length }

// Frame describes one independently decodable zstd frame of the object.
// CompOff and StreamOff are derived by ParseIndex from the frames that came
// before it (prefix sums); they are not stored in the index itself.
type Frame struct {
	// CompLen is the frame's compressed size in the object.
	CompLen uint32
	// StreamLen is the frame's decompressed size.
	StreamLen uint32
	// SHA256 is the digest of the frame's CompLen compressed bytes, verified
	// before anything decodes them (see NewReaderAt).
	SHA256 [32]byte
	// CompOff is the frame's offset within the object's compressed stream
	// (i.e. its object offset is Index.StreamStart + CompOff).
	CompOff int64
	// StreamOff is the frame's offset within the decompressed stream.
	StreamOff int64
}

// Index is a parsed, verified `.zidx` file.
type Index struct {
	// Layout is LayoutSparse or LayoutPlain.
	Layout uint32
	// LogicalSize is the size of the restored file.
	LogicalSize int64
	// StreamStart is the object offset of the first zstd frame.
	StreamStart int64
	// ObjectSize is the total compressed object size in bytes.
	ObjectSize int64
	// StreamSize is the total decompressed stream size.
	StreamSize int64
	// Frames is the frame table, in object (and stream) order.
	Frames []Frame
	// Extents is the extent table, in file-offset order.
	Extents []Extent
}

// addNonNeg adds two non-negative int64s and reports an error instead of
// wrapping on overflow. Both operands non-negative is what every caller here
// already established (sizes are rejected below zero as soon as they are
// read), so an overflow is exactly a sum that comes back negative.
func addNonNeg(a, b int64) (int64, error) {
	if a < 0 || b < 0 {
		return 0, fmt.Errorf("lazysnapshot: negative operand in sum (%d, %d)", a, b)
	}
	s := a + b
	if s < 0 {
		return 0, fmt.Errorf("lazysnapshot: integer overflow adding %d and %d", a, b)
	}
	return s, nil
}

// cursor reads an index body with an explicit bounds check on every field, so
// a short or truncated buffer is an error, never a panic or an
// out-of-bounds read of attacker-controlled length.
type cursor struct{ b []byte }

func (c *cursor) take(n int) ([]byte, error) {
	if n < 0 || len(c.b) < n {
		return nil, fmt.Errorf("lazysnapshot: truncated index (need %d bytes, have %d)", n, len(c.b))
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out, nil
}

func (c *cursor) u32() (uint32, error) {
	b, err := c.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// i64 reads a little-endian i64 and rejects a negative value (the sign bit
// set): every integer field in the format is a size or an offset.
func (c *cursor) i64() (int64, error) {
	b, err := c.take(8)
	if err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint64(b)
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("lazysnapshot: negative-looking field 0x%x", v)
	}
	return int64(v), nil
}

// ParseIndex verifies b against want and, only if every check passes, parses
// it into an Index. It is verify-then-parse: want is checked before a single
// field is interpreted, and every bound from the format is checked before the
// value it bounds is used to size or index anything, so a short, truncated or
// adversarial b fails with an error instead of panicking or over-allocating.
//
// want is the index's SHA-256 as carried out of band (the manifest, via
// atelet and ateworker's env; see the design doc's security section): b is
// untrusted bytes from shared storage, and want is not.
func ParseIndex(b []byte, want [32]byte) (*Index, error) {
	if len(b) > MaxIndexBytes {
		return nil, fmt.Errorf("lazysnapshot: index is %d bytes, over the %d limit", len(b), MaxIndexBytes)
	}
	if len(b) < minIndexBytes {
		return nil, fmt.Errorf("lazysnapshot: index is %d bytes, shorter than the %d-byte header+trailer", len(b), minIndexBytes)
	}
	got := sha256.Sum256(b)
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return nil, fmt.Errorf("lazysnapshot: index digest mismatch")
	}
	body, trailer := b[:len(b)-trailerSize], b[len(b)-trailerSize:]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:], trailer) != 1 {
		return nil, fmt.Errorf("lazysnapshot: index trailer does not match its own body")
	}

	c := &cursor{b: body}
	magic, err := c.take(len(indexMagic))
	if err != nil {
		return nil, err
	}
	if string(magic) != indexMagic {
		return nil, fmt.Errorf("lazysnapshot: bad magic %q", magic)
	}
	version, err := c.u32()
	if err != nil {
		return nil, err
	}
	if version != IndexVersion {
		return nil, fmt.Errorf("lazysnapshot: unsupported index version %d", version)
	}
	layout, err := c.u32()
	if err != nil {
		return nil, err
	}
	if layout != LayoutSparse && layout != LayoutPlain {
		return nil, fmt.Errorf("lazysnapshot: unknown layout %d", layout)
	}
	logicalSize, err := c.i64()
	if err != nil {
		return nil, err
	}
	streamStart, err := c.i64()
	if err != nil {
		return nil, err
	}
	wantStreamStart := plainStreamStart
	if layout == LayoutSparse {
		wantStreamStart = sparseStreamStart
	}
	if streamStart != wantStreamStart {
		return nil, fmt.Errorf("lazysnapshot: streamStart %d does not match layout %d (want %d)", streamStart, layout, wantStreamStart)
	}
	objectSize, err := c.i64()
	if err != nil {
		return nil, err
	}
	if objectSize < streamStart {
		return nil, fmt.Errorf("lazysnapshot: objectSize %d smaller than streamStart %d", objectSize, streamStart)
	}
	streamSize, err := c.i64()
	if err != nil {
		return nil, err
	}
	frameCount, err := c.u32()
	if err != nil {
		return nil, err
	}
	if frameCount > MaxFrameCount {
		return nil, fmt.Errorf("lazysnapshot: frameCount %d over the %d limit", frameCount, MaxFrameCount)
	}
	extentCount, err := c.u32()
	if err != nil {
		return nil, err
	}
	if extentCount > MaxExtentCount {
		return nil, fmt.Errorf("lazysnapshot: extentCount %d over the %d limit", extentCount, MaxExtentCount)
	}
	// Check the declared counts against the bytes actually in hand before
	// sizing any allocation from them: frameCount and extentCount are still
	// attacker-controlled here, and each is bounded well above what 64 MiB
	// of index can really hold.
	need := int64(frameCount)*frameEntrySize + int64(extentCount)*extentEntrySize
	if int64(len(c.b)) < need {
		return nil, fmt.Errorf("lazysnapshot: truncated index (need %d more bytes for %d frames + %d extents, have %d)",
			need, frameCount, extentCount, len(c.b))
	}

	frames := make([]Frame, frameCount)
	var sumComp, sumStream int64
	for i := range frames {
		compLen, err := c.u32()
		if err != nil {
			return nil, err
		}
		streamLen, err := c.u32()
		if err != nil {
			return nil, err
		}
		sumBytes, err := c.take(sha256.Size)
		if err != nil {
			return nil, err
		}
		if compLen == 0 || compLen > MaxFrameComp {
			return nil, fmt.Errorf("lazysnapshot: frame %d compLen %d out of range", i, compLen)
		}
		if streamLen == 0 || streamLen > MaxFrameStream {
			return nil, fmt.Errorf("lazysnapshot: frame %d streamLen %d out of range", i, streamLen)
		}
		f := Frame{CompLen: compLen, StreamLen: streamLen, CompOff: sumComp, StreamOff: sumStream}
		copy(f.SHA256[:], sumBytes)
		frames[i] = f
		if sumComp, err = addNonNeg(sumComp, int64(compLen)); err != nil {
			return nil, err
		}
		if sumStream, err = addNonNeg(sumStream, int64(streamLen)); err != nil {
			return nil, err
		}
	}
	if sumComp != objectSize-streamStart {
		return nil, fmt.Errorf("lazysnapshot: frames total %d compressed bytes, object declares %d", sumComp, objectSize-streamStart)
	}
	if sumStream != streamSize {
		return nil, fmt.Errorf("lazysnapshot: frames total %d decoded bytes, streamSize declares %d", sumStream, streamSize)
	}

	extents, err := parseExtents(c, layout, logicalSize, streamSize, extentCount)
	if err != nil {
		return nil, err
	}
	if len(c.b) != 0 {
		return nil, fmt.Errorf("lazysnapshot: %d trailing bytes after the extent table", len(c.b))
	}

	return &Index{
		Layout:      layout,
		LogicalSize: logicalSize,
		StreamStart: streamStart,
		ObjectSize:  objectSize,
		StreamSize:  streamSize,
		Frames:      frames,
		Extents:     extents,
	}, nil
}

// parseExtents reads and validates the extent table. For LayoutSparse it
// re-derives every extent's streamOff from the extents that came before it
// (see LayoutSparse) and rejects a declared value that disagrees; for
// LayoutPlain it requires exactly the one extent (or none) the format allows.
func parseExtents(c *cursor, layout uint32, logicalSize, streamSize int64, extentCount uint32) ([]Extent, error) {
	extents := make([]Extent, extentCount)
	switch layout {
	case LayoutPlain:
		switch {
		case logicalSize == 0 && extentCount != 0:
			return nil, fmt.Errorf("lazysnapshot: plain layout with logicalSize 0 declares %d extents", extentCount)
		case logicalSize > 0 && extentCount != 1:
			return nil, fmt.Errorf("lazysnapshot: plain layout with logicalSize %d declares %d extents, want 1", logicalSize, extentCount)
		}
		if extentCount == 1 {
			e, err := readExtentEntry(c)
			if err != nil {
				return nil, err
			}
			if e.FileOff != 0 || e.Length != logicalSize || e.StreamOff != 0 {
				return nil, fmt.Errorf("lazysnapshot: plain layout extent is %+v, want {0 %d 0}", e, logicalSize)
			}
			extents[0] = e
		}
		if streamSize != logicalSize {
			return nil, fmt.Errorf("lazysnapshot: plain layout streamSize %d does not match logicalSize %d", streamSize, logicalSize)
		}
		return extents, nil
	default: // LayoutSparse, already validated by the caller.
		expected := int64(8) // past the stream's leading totalSize:i64.
		prevEnd := int64(0)
		for i := range extents {
			e, err := readExtentEntry(c)
			if err != nil {
				return nil, err
			}
			if e.Length <= 0 {
				return nil, fmt.Errorf("lazysnapshot: extent %d is empty", i)
			}
			if e.FileOff < prevEnd {
				return nil, fmt.Errorf("lazysnapshot: extent %d (off=%d) overlaps or precedes the one before it (end=%d)", i, e.FileOff, prevEnd)
			}
			end, err := addNonNeg(e.FileOff, e.Length)
			if err != nil {
				return nil, err
			}
			if end > logicalSize {
				return nil, fmt.Errorf("lazysnapshot: extent %d (%d+%d) exceeds logicalSize %d", i, e.FileOff, e.Length, logicalSize)
			}
			expected += 16 // this extent's off:i64 | length:i64 header.
			if e.StreamOff != expected {
				return nil, fmt.Errorf("lazysnapshot: extent %d declares streamOff %d, derived %d", i, e.StreamOff, expected)
			}
			lastByte, err := addNonNeg(e.StreamOff, e.Length)
			if err != nil {
				return nil, err
			}
			if lastByte > streamSize {
				return nil, fmt.Errorf("lazysnapshot: extent %d data (%d+%d) exceeds streamSize %d", i, e.StreamOff, e.Length, streamSize)
			}
			expected += e.Length
			prevEnd = end
			extents[i] = e
		}
		// expected now sits where the stream's end-of-frames sentinel
		// (-1:i64) belongs; streamSize must have room for exactly that.
		if expected+8 != streamSize {
			return nil, fmt.Errorf("lazysnapshot: streamSize %d inconsistent with the extent table (derived %d)", streamSize, expected+8)
		}
		return extents, nil
	}
}

func readExtentEntry(c *cursor) (Extent, error) {
	fileOff, err := c.i64()
	if err != nil {
		return Extent{}, err
	}
	length, err := c.i64()
	if err != nil {
		return Extent{}, err
	}
	streamOff, err := c.i64()
	if err != nil {
		return Extent{}, err
	}
	return Extent{FileOff: fileOff, Length: length, StreamOff: streamOff}, nil
}

// frameRec is one frame as recorded by IndexBuilder, before it is marshalled.
type frameRec struct {
	compLen, streamLen uint32
	sum                [32]byte
}

// IndexBuilder accumulates an upload's frame and extent tables and marshals
// them into a `.zidx` file. Callers add frames in write order (AddFrame), set
// the extent table or mark the object plain exactly once (SetExtents or
// SetPlain), then Marshal. A zero IndexBuilder is ready to use.
type IndexBuilder struct {
	mu          sync.Mutex
	layout      uint32 // 0 until SetExtents/SetPlain.
	logicalSize int64
	extents     []Extent
	frames      []frameRec
	sumComp     int64
	sumStream   int64
}

// AddFrame records one compressed frame, in the order it is written to the
// object. sum is the SHA-256 of its compLen compressed bytes.
func (b *IndexBuilder) AddFrame(compLen, streamLen int, sum [32]byte) error {
	if compLen <= 0 || compLen > MaxFrameComp {
		return fmt.Errorf("lazysnapshot: frame compLen %d out of range", compLen)
	}
	if streamLen <= 0 || streamLen > MaxFrameStream {
		return fmt.Errorf("lazysnapshot: frame streamLen %d out of range", streamLen)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.frames) >= MaxFrameCount {
		return fmt.Errorf("lazysnapshot: more than %d frames", MaxFrameCount)
	}
	sumComp, err := addNonNeg(b.sumComp, int64(compLen))
	if err != nil {
		return err
	}
	sumStream, err := addNonNeg(b.sumStream, int64(streamLen))
	if err != nil {
		return err
	}
	b.frames = append(b.frames, frameRec{compLen: uint32(compLen), streamLen: uint32(streamLen), sum: sum})
	b.sumComp, b.sumStream = sumComp, sumStream
	return nil
}

// SetExtents marks the object as LayoutSparse with the given logical size and
// extent table, in file order. It may be called only once, and not together
// with SetPlain.
func (b *IndexBuilder) SetExtents(logicalSize int64, extents []Extent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.layout != 0 {
		return fmt.Errorf("lazysnapshot: index layout already set")
	}
	if logicalSize < 0 {
		return fmt.Errorf("lazysnapshot: negative logicalSize %d", logicalSize)
	}
	if len(extents) > MaxExtentCount {
		return fmt.Errorf("lazysnapshot: more than %d extents", MaxExtentCount)
	}
	b.layout = LayoutSparse
	b.logicalSize = logicalSize
	b.extents = append([]Extent(nil), extents...)
	return nil
}

// SetPlain marks the object as LayoutPlain: a plain zstd stream of a file of
// logicalSize bytes, with no sparse header. It may be called only once, and
// not together with SetExtents.
func (b *IndexBuilder) SetPlain(logicalSize int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.layout != 0 {
		return fmt.Errorf("lazysnapshot: index layout already set")
	}
	if logicalSize < 0 {
		return fmt.Errorf("lazysnapshot: negative logicalSize %d", logicalSize)
	}
	b.layout = LayoutPlain
	b.logicalSize = logicalSize
	if logicalSize > 0 {
		b.extents = []Extent{{FileOff: 0, Length: logicalSize, StreamOff: 0}}
	}
	return nil
}

// Marshal assembles the index and returns it with its own SHA-256, the value
// a caller stores out of band and later passes to ParseIndex as want.
func (b *IndexBuilder) Marshal() ([]byte, [32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.layout == 0 {
		return nil, [32]byte{}, fmt.Errorf("lazysnapshot: index layout not set (call SetExtents or SetPlain)")
	}
	streamStart := plainStreamStart
	if b.layout == LayoutSparse {
		streamStart = sparseStreamStart
	}
	objectSize, err := addNonNeg(streamStart, b.sumComp)
	if err != nil {
		return nil, [32]byte{}, err
	}

	total := int64(headerSize) + int64(len(b.frames))*frameEntrySize + int64(len(b.extents))*extentEntrySize + trailerSize
	if total > MaxIndexBytes {
		return nil, [32]byte{}, fmt.Errorf("lazysnapshot: index would be %d bytes, over the %d limit", total, MaxIndexBytes)
	}

	buf := make([]byte, 0, total)
	buf = append(buf, indexMagic...)
	buf = binary.LittleEndian.AppendUint32(buf, IndexVersion)
	buf = binary.LittleEndian.AppendUint32(buf, b.layout)
	buf = binary.LittleEndian.AppendUint64(buf, uint64(b.logicalSize))
	buf = binary.LittleEndian.AppendUint64(buf, uint64(streamStart))
	buf = binary.LittleEndian.AppendUint64(buf, uint64(objectSize))
	buf = binary.LittleEndian.AppendUint64(buf, uint64(b.sumStream))
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(b.frames)))
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(b.extents)))
	for _, f := range b.frames {
		buf = binary.LittleEndian.AppendUint32(buf, f.compLen)
		buf = binary.LittleEndian.AppendUint32(buf, f.streamLen)
		buf = append(buf, f.sum[:]...)
	}
	for _, e := range b.extents {
		buf = binary.LittleEndian.AppendUint64(buf, uint64(e.FileOff))
		buf = binary.LittleEndian.AppendUint64(buf, uint64(e.Length))
		buf = binary.LittleEndian.AppendUint64(buf, uint64(e.StreamOff))
	}
	trailer := sha256.Sum256(buf)
	buf = append(buf, trailer[:]...)
	digest := sha256.Sum256(buf)
	return buf, digest, nil
}
