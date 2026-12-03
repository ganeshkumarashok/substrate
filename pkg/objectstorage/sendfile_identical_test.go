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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestWriteSparseZstdByteIdenticalToBaseline pins writeSparseZstd's compressed
// output, by SHA-256, against values captured from the pre-lazy-restore
// implementation (base commit 970b3e89d, before the frame observer hook and
// the writeSparseHeader/writeSparseBody split this package added for
// SendFileIndexed). The hook is meant to add an optional, purely observing
// side channel; this test is what proves it does not also change the bytes
// a default (non-indexed) upload writes.
//
// The golden hashes were produced by running the base commit's
// writeSparseZstd (verbatim, in an isolated module alongside its own
// sparseExtents and parZstd) over these same deterministic files — once on
// darwin and once on linux/arm64 (golang:1.27 in Docker). Most cases hash the
// same on both: sha256Linux is left empty and sha256Darwin is used
// everywhere. A few (any case with a hole *and* data, i.e. a real extent
// boundary) hash differently per OS: this is a genuine, pre-existing
// property of the unchanged baseline itself, not something introduced by the
// refactor here — SEEK_DATA/SEEK_HOLE reports sparseness differently between
// darwin's filesystem (as exposed to this repo's working copy) and a native
// Linux one, which changes the extent layout sparseExtents detects, and
// therefore the compressed bytes written. Each platform's code here was
// re-derived from the SAME oracle run on that platform, so a sha256Linux
// value is exactly what the pre-lazy-restore baseline itself produces on
// Linux for that case, confirmed by running the extracted baseline inside
// the same Docker container used to run this test.
func TestWriteSparseZstdByteIdenticalToBaseline(t *testing.T) {
	const M = 1 << 20
	cases := []struct {
		name        string
		size        int64
		regions     [][2]int64
		seed        int64
		sha256      string // workers=1 and workers=4 produced the same hash; darwin value, or both OSes' if sha256Linux is empty.
		sha256Linux string // only set when it differs from sha256 (darwin) — see the doc comment above.
	}{
		{"empty", 0, nil, 1,
			"08528d67f5a9c83f06c54884645d145814fda705641da772fa9a0857fbaf53fc", ""},
		{"all-hole", 4 * M, nil, 2,
			"17d41791cd640096d7fa6c16e9ca5d28a8c66d5425c28aff495c43bf14912ee7", ""},
		{"all-data", 256 << 10, [][2]int64{{0, 256 << 10}}, 3,
			"f2ee47522cd9fa337c4e5b90afd9eb1fd5d8b7d514893c1e7d15836c853ed167", ""},
		{"leading-hole", 2 * M, [][2]int64{{1 * M, 64 << 10}}, 4,
			"dc1e4d21aefe8b4d8a38aee393240604c781a51f830ad2d720d3ef47986cf4d4",
			"69ea2f92b94dc99cbedbb7461c700666cbaf077346757b63dc6295f2e0ea52e7"},
		{"trailing-hole", 2 * M, [][2]int64{{0, 64 << 10}}, 5,
			"a1ba526aa0e9af274b8fc8193cd83249acae5d9dd3825f6ebe8b85fc4c7487eb",
			"972c828f75cfa84d848a01881723e062d0611d3bba4cfae1b52df5a0346ae011"},
		{"one-byte-extent-start", 1 * M, [][2]int64{{0, 1}}, 6,
			"d2fa4682fce4df6a3e7ee652e28b71a3282b1dbfe017acc4c5216803c0397993",
			"9ab90480019a7ab811688ac17e3e4e5888ddb52827364845a85616e3a95ca8f1"},
		{"one-byte-extent-end", 1 * M, [][2]int64{{M - 1, 1}}, 7,
			"7aa98aa59890348be6df48dc40c29bbef931bb9af3c6d5868196eb4d4d98cb25",
			"8483f24ab75f750c02656685f1ca107ee3a2327cd4a31b37e04b2bf45ed54dc2"},
		{"multi-extent", 10 * M, [][2]int64{
			{0, 4096}, {2 * M, 100000}, {5 * M, 8192}, {9*M + 7, 12345},
		}, 8,
			"3dddcb3fe056fe0efc68704495bd54dae6ec8cc6186ccf1e444ab7b49140c78e",
			"d5502c0c71d9b2517f3fa4a270d9814f911a5d094d271e6362f4fb1545ee3e97"},
		{"big", 20 * M, [][2]int64{{0, 20 * M}}, 9,
			"0925db2dc8e5046eadd3a9d9236bf1190b7dcc4664a048cf4d0cd1a1b95edf4a", ""},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		path := filepath.Join(dir, tc.name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(tc.size); err != nil {
			t.Fatal(err)
		}
		r := rand.New(rand.NewSource(tc.seed)) //nolint:gosec // deterministic test fixture, not a secret.
		for _, reg := range tc.regions {
			off, length := reg[0], reg[1]
			buf := make([]byte, length)
			r.Read(buf) //nolint:errcheck,gosec
			if _, err := f.WriteAt(buf, off); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		f.Close()

		want := tc.sha256
		if runtime.GOOS == "linux" && tc.sha256Linux != "" {
			want = tc.sha256Linux
		}

		for _, workers := range []int{1, 4} {
			t.Run(tc.name, func(t *testing.T) {
				src, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer src.Close()
				h := sha256.New()
				if _, _, err := writeSparseZstd(context.Background(), h, src, workers); err != nil {
					t.Fatalf("writeSparseZstd(workers=%d): %v", workers, err)
				}
				if got := hex.EncodeToString(h.Sum(nil)); got != want {
					t.Errorf("writeSparseZstd(workers=%d) sha256 = %s, want %s (byte-for-byte drift from the pre-lazy-restore baseline)",
						workers, got, want)
				}
			})
		}
	}
}
