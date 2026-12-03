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
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// TestCopyZstdSparseClearsStaleBytes checks that a destination holding bytes from
// an earlier attempt is emptied first, so the zero regions skipped as holes read
// back as zeros rather than as the stale bytes. An empty destination is not
// truncated (see copyZstdSparse); both must produce the same file.
func TestCopyZstdSparseClearsStaleBytes(t *testing.T) {
	want := append(make([]byte, 192<<10), bytes.Repeat([]byte{1}, 64<<10)...)
	var z bytes.Buffer
	zw, err := zstd.NewWriter(&z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []int{0, 512 << 10} {
		path := filepath.Join(t.TempDir(), "pages.img")
		if err := os.WriteFile(path, bytes.Repeat([]byte{0xff}, stale), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := zstd.NewReader(bytes.NewReader(z.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		size, written, err := copyZstdSparse(f, zr)
		zr.Close()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatalf("stale=%d: copyZstdSparse: %v", stale, err)
		}
		if size != int64(len(want)) || written != 64<<10 {
			t.Errorf("stale=%d: size %d written %d, want %d and %d", stale, size, written, len(want), 64<<10)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("stale=%d: decoded file differs from the source (len %d, want %d)", stale, len(got), len(want))
		}
	}
}
