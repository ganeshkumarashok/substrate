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

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestTruncate checks that truncate empties a destination a refused attempt wrote
// to and rewinds it, and that an empty destination stays empty and rewound.
func TestTruncate(t *testing.T) {
	for _, prior := range []string{"", "bytes a refused attempt wrote"} {
		f, err := os.Create(filepath.Join(t.TempDir(), "pages.img"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(prior); err != nil {
			t.Fatal(err)
		}
		if err := truncate(f); err != nil {
			t.Fatalf("prior %q: truncate: %v", prior, err)
		}
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		off, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() != 0 || off != 0 {
			t.Errorf("prior %q: size %d offset %d after truncate, want 0 and 0", prior, fi.Size(), off)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestTruncateLeavesEmptyFileAlone checks that truncate makes no truncate call on
// an empty file. On ext4 (and XFS) truncating to zero arms a flush on close even
// when the file is already empty, which put a multi-GiB writeback on the restore
// critical path. ftruncate updates mtime even when the size does not change, so
// an unchanged mtime shows that no truncate reached the filesystem.
func TestTruncateLeavesEmptyFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pages.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := time.Unix(1_000_000_000, 0)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := truncate(f); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(old) {
		t.Errorf("truncate touched an empty file (mtime %v, want %v): it must not truncate an empty destination", fi.ModTime(), old)
	}
}
