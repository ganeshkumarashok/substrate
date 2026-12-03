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

package objectstoreplugin

import "testing"

// Fuzz targets for the read server's request decoder: parseRangeHeader and
// bearerCapability are the only two things this server parses out of a
// request before a session and capability are known to be valid (the design
// doc's §7.3 "API surface test. Fuzzing of the request decoder"). Neither may
// panic or hang on any input, and parseRangeHeader's returned length must
// never exceed maxRangeBytes (S4).

func FuzzParseRangeHeader(f *testing.F) {
	for _, seed := range []string{
		"",
		"bytes=0-9",
		"bytes=0-0",
		"bytes=100-199",
		"bytes=-10-20",
		"bytes=50-10",
		"bytes=0-9,20-29",
		"bytes=-500",
		"bytes=500-",
		"bytes=a-b",
		"bytes=0-16777216",
		"bytes=0-16777215",
		"bytes=9223372036854775807-9223372036854775807",
		"bytes=-9223372036854775808--9223372036854775808",
		"BYTES=0-9",
		"bytes =0-9",
		"bytes=00-09",
		"bytes=0-9 ",
		"bytes=+0-+9",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		off, n, err := parseRangeHeader(header)
		if err != nil {
			if off != 0 || n != 0 {
				t.Fatalf("parseRangeHeader(%q) returned an error but off=%d n=%d, want both zero", header, off, n)
			}
			return
		}
		if off < 0 {
			t.Fatalf("parseRangeHeader(%q) = off %d, want >= 0", header, off)
		}
		if n <= 0 || n > maxRangeBytes {
			t.Fatalf("parseRangeHeader(%q) = n %d, want in (0, %d]", header, n, maxRangeBytes)
		}
		// The handler computes off+n-1 for the Content-Range header; that must
		// not overflow for any (off, n) parseRangeHeader can return.
		if n > 0 && off > (1<<63-1)-(n-1) {
			t.Fatalf("parseRangeHeader(%q) = off %d, n %d: off+n-1 overflows", header, off, n)
		}
	})
}

func FuzzBearerCapability(f *testing.F) {
	for _, seed := range []string{
		"",
		"Bearer ",
		"Bearer AAAA",
		"bearer AAAA",
		"Bearer " + "A",
		"Basic AAAA",
		"Bearer \x00\x01\x02",
		"Bearer " + string([]byte{0xff, 0xfe}),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		b, ok := bearerCapability(header)
		if !ok && b != nil {
			t.Fatalf("bearerCapability(%q) = (%v, false), want a nil slice on failure", header, b)
		}
		if ok && len(b) == 0 {
			t.Fatalf("bearerCapability(%q) = (empty, true), want ok only for a non-empty capability", header)
		}
	})
}
