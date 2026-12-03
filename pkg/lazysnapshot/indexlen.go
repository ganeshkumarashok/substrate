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

import "fmt"

// HeaderBytes is how many leading bytes of a `.zidx` object IndexLength
// needs: the fixed-size header, up to and including frameCount and
// extentCount, before the variable-length frame and extent tables begin. A
// caller that does not otherwise know a `.zidx` object's size (spec section
// 4: "its exact size is not in the config") fetches exactly this many bytes
// first, computes the object's full length with IndexLength, and then
// fetches the rest.
const HeaderBytes = headerSize

// IndexLength computes a `.zidx` object's exact total length from its first
// HeaderBytes bytes alone (header), so a caller can fetch the rest of the
// object with one more bounded range read instead of guessing a size or
// growing its read speculatively.
//
// header's fields are used only to compute this length: frameCount and
// extentCount are bounds-checked exactly as ParseIndex checks them (and the
// resulting length is itself capped at MaxIndexBytes), so a malformed or
// adversarial header cannot make this return an unreasonable length, but
// nothing here otherwise validates header — not its magic, not its trailer,
// not any other field. ParseIndex's digest check still covers every byte of
// the object once the caller has fetched that many: this function only ever
// saves a caller a guess about how much to fetch, never substitutes for that
// check.
func IndexLength(header []byte) (int64, error) {
	if len(header) < HeaderBytes {
		return 0, fmt.Errorf("lazysnapshot: index header is %d bytes, need at least %d", len(header), HeaderBytes)
	}
	c := &cursor{b: header[:HeaderBytes]}
	// magic, version, layout, logicalSize, streamStart, objectSize, streamSize:
	// skipped over (in order) to reach frameCount/extentCount; none of their
	// values are needed to compute a length. Every take() here is already
	// guaranteed enough bytes (len(header) was checked against HeaderBytes
	// above), but i64() still rejects a negative-looking size field exactly as
	// ParseIndex's own cursor does — defense in depth, not something this
	// function relies on for its own correctness.
	if _, err := c.take(len(indexMagic)); err != nil {
		return 0, err
	}
	for range 2 { // version, layout
		if _, err := c.u32(); err != nil {
			return 0, err
		}
	}
	for range 4 { // logicalSize, streamStart, objectSize, streamSize
		if _, err := c.i64(); err != nil {
			return 0, err
		}
	}
	frameCount, err := c.u32()
	if err != nil {
		return 0, err
	}
	extentCount, err := c.u32()
	if err != nil {
		return 0, err
	}
	if frameCount > MaxFrameCount {
		return 0, fmt.Errorf("lazysnapshot: frameCount %d over the %d limit", frameCount, MaxFrameCount)
	}
	if extentCount > MaxExtentCount {
		return 0, fmt.Errorf("lazysnapshot: extentCount %d over the %d limit", extentCount, MaxExtentCount)
	}
	total := int64(headerSize) + int64(frameCount)*frameEntrySize + int64(extentCount)*extentEntrySize + int64(trailerSize)
	if total > MaxIndexBytes {
		return 0, fmt.Errorf("lazysnapshot: computed index length %d exceeds the %d byte limit", total, MaxIndexBytes)
	}
	return total, nil
}
