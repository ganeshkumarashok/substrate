//go:build linux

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

package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

// testLogger returns a *log.Logger that writes to t.Log, so test output
// shows up under `go test -v` without touching stderr/stdout directly.
func testLogger(t *testing.T) *log.Logger {
	return log.New(testWriter{t}, "", 0)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", bytes.TrimRight(p, "\n"))
	return len(p), nil
}

// readAsyncAll drives ar through exactly one AddRead/Wait cycle to read its
// first size bytes, asserts a clean, full completion, and closes ar. size
// must not exceed ar.MaxReadBytes().
func readAsyncAll(t *testing.T, ar stateio.AsyncReader, size int) []byte {
	t.Helper()
	memfd, buf, err := stateio.CreateMappedMemoryFD(t.Name(), size)
	if err != nil {
		t.Fatalf("CreateMappedMemoryFD: %v", err)
	}
	defer unix.Close(int(memfd))
	defer unix.Munmap(buf)

	df, err := ar.RegisterDestinationFD(memfd, uint64(size), nil)
	if err != nil {
		t.Fatalf("RegisterDestinationFD: %v", err)
	}
	ar.AddRead(0, 0, df, memmap.FileRange{Start: 0, End: uint64(size)}, buf)
	cs, err := ar.Wait(nil, 1)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if len(cs) != 1 {
		t.Fatalf("Wait returned %d completions, want 1", len(cs))
	}
	if cs[0].Err != nil {
		t.Fatalf("completion error: %v", cs[0].Err)
	}
	if cs[0].N != uint64(size) {
		t.Fatalf("completion N = %d, want %d", cs[0].N, size)
	}
	if err := ar.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	out := make([]byte, size)
	copy(out, buf)
	return out
}

// newTestServer returns a goferServer rooted at a fresh temp directory,
// along with that directory's path.
func newTestServer(t *testing.T, cfg *config) *goferServer {
	t.Helper()
	srv, err := newGoferServer(cfg, testLogger(t))
	if err != nil {
		t.Fatalf("newGoferServer: %v", err)
	}
	t.Cleanup(srv.Destroy)
	return srv
}

func passthroughConfig(dir string) *config {
	return &config{V: 1, RestoreDir: dir, Passthrough: true}
}

func writeRestoreFile(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
}

func TestOpenReadLocalServesAllThreeFiles(t *testing.T) {
	dir := t.TempDir()
	want := map[string][]byte{
		checkpointfiles.StateFileName:         []byte("fake checkpoint.img contents"),
		checkpointfiles.PagesMetadataFileName: []byte("fake pages_meta.img contents"),
		checkpointfiles.PagesFileName:         bytes.Repeat([]byte("PAGE"), 1024), // 4 KiB
	}
	for name, content := range want {
		writeRestoreFile(t, dir, name, content)
	}

	srv := newTestServer(t, passthroughConfig(dir))
	for name, content := range want {
		ar, err := srv.OpenRead(name)
		if err != nil {
			t.Fatalf("OpenRead(%q): %v", name, err)
		}
		got := readAsyncAll(t, ar, len(content))
		if !bytes.Equal(got, content) {
			t.Errorf("OpenRead(%q) content = %q, want %q", name, got, content)
		}
	}
}

func TestOpenReadPagesFileUsesPagesFileReader(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("x"), 8192)
	writeRestoreFile(t, dir, checkpointfiles.PagesFileName, content)

	srv := newTestServer(t, passthroughConfig(dir))
	ar, err := srv.OpenRead(checkpointfiles.PagesFileName)
	if err != nil {
		t.Fatalf("OpenRead: %v", err)
	}
	defer ar.Close()
	if _, ok := ar.(*stateio.FDReader); !ok {
		t.Errorf("OpenRead(pages.img) returned %T, want *stateio.FDReader (from NewPagesFileFDReaderDefault)", ar)
	}
	if ar.MaxReadBytes() != 4<<20 {
		t.Errorf("MaxReadBytes() = %d, want 4 MiB", ar.MaxReadBytes())
	}
}

func TestOpenReadMiscFileReaderSettings(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	srv := newTestServer(t, passthroughConfig(dir))
	ar, err := srv.OpenRead(checkpointfiles.StateFileName)
	if err != nil {
		t.Fatalf("OpenRead: %v", err)
	}
	defer ar.Close()
	if got, want := ar.MaxReadBytes(), uint64(localMiscMaxReadBytes); got != want {
		t.Errorf("MaxReadBytes() = %d, want %d", got, want)
	}
	if got, want := ar.MaxRanges(), localMiscMaxRanges; got != want {
		t.Errorf("MaxRanges() = %d, want %d", got, want)
	}
	if got, want := ar.MaxParallel(), localMiscMaxParallel; got != want {
		t.Errorf("MaxParallel() = %d, want %d", got, want)
	}
}

func TestOpenReadUnknownName(t *testing.T) {
	dir := t.TempDir()
	srv := newTestServer(t, passthroughConfig(dir))
	for _, name := range []string{
		"unknown.img",
		"",
		"checkpoint.img.bak",
		"Checkpoint.img", // wrong case
	} {
		if _, err := srv.OpenRead(name); err == nil {
			t.Errorf("OpenRead(%q) succeeded, want error", name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("OpenRead(%q) error = %v, want wrapping fs.ErrNotExist", name, err)
		}
	}
}

func TestOpenReadPathTraversalNames(t *testing.T) {
	dir := t.TempDir()
	// A sibling file outside restore_dir that a traversal attempt might
	// otherwise be able to reach.
	outsideDir := t.TempDir()
	secret := filepath.Join(outsideDir, "secret")
	if err := os.WriteFile(secret, []byte("do not serve me"), 0o600); err != nil {
		t.Fatalf("writing secret file: %v", err)
	}
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("real checkpoint.img"))

	srv := newTestServer(t, passthroughConfig(dir))
	for _, name := range []string{
		"../" + filepath.Base(outsideDir) + "/secret",
		"../../etc/passwd",
		"/etc/passwd",
		secret,
		"sub/" + checkpointfiles.StateFileName,
		checkpointfiles.StateFileName + "/../" + checkpointfiles.StateFileName,
	} {
		if _, err := srv.OpenRead(name); err == nil {
			t.Errorf("OpenRead(%q) succeeded, want error (path traversal must be refused)", name)
		}
	}
}

func TestOpenReadRefusesSymlinkInRestoreDir(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()
	target := filepath.Join(outsideDir, "other-actors-pages.img")
	if err := os.WriteFile(target, []byte("someone else's memory"), 0o600); err != nil {
		t.Fatalf("writing symlink target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(dir, checkpointfiles.PagesFileName)); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}
	// The other two files are real, so only the symlinked one should fail.
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("checkpoint"))
	writeRestoreFile(t, dir, checkpointfiles.PagesMetadataFileName, []byte("meta"))

	srv := newTestServer(t, passthroughConfig(dir))
	if _, err := srv.OpenRead(checkpointfiles.PagesFileName); err == nil {
		t.Fatal("OpenRead(pages.img) through a symlink succeeded, want refusal")
	} else if !strings.Contains(err.Error(), "symlink") {
		t.Errorf("error = %v, want it to mention the symlink refusal", err)
	}
	if _, err := srv.OpenRead(checkpointfiles.StateFileName); err != nil {
		t.Errorf("OpenRead(checkpoint.img) (a real, non-symlinked file) failed: %v", err)
	}
}

// TestNewGoferServerRefusesSymlinkedRestoreDir is a regression test for F3: a
// restore_dir whose own directory entry has been replaced with a symlink
// (e.g. by a compromised worker pod sharing the node's /var/lib/ate) must be
// refused outright, exactly like a symlink for one of the files *inside*
// restore_dir already is (TestOpenReadRefusesSymlinkInRestoreDir above).
// Before the fix, newGoferServer opened cfg.RestoreDir with a plain
// unix.Open with no symlink protection, so it silently followed the symlink
// and every subsequent RESOLVE_BENEATH open in openLocal ended up sandboxed
// to the symlink's target instead of the real restore_dir.
func TestNewGoferServerRefusesSymlinkedRestoreDir(t *testing.T) {
	realDir := t.TempDir()
	writeRestoreFile(t, realDir, checkpointfiles.StateFileName, []byte("someone else's checkpoint.img"))

	parent := t.TempDir()
	restoreDir := filepath.Join(parent, "restore")
	if err := os.Symlink(realDir, restoreDir); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	srv, err := newGoferServer(passthroughConfig(restoreDir), testLogger(t))
	if err == nil {
		srv.Destroy()
		t.Fatal("newGoferServer succeeded with a symlinked restore_dir, want refusal")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Errorf("error = %v, want it to mention the symlink refusal", err)
	}
}

// TestNewGoferServerAllowsRestoreDirUnderSymlinkedAncestor confirms the F3
// fix is scoped to restore_dir's own leaf path component: an *ancestor*
// directory being a symlink (as happens for e.g. /run on some distros, or
// simply because a test puts restore_dir under t.TempDir(), which on macOS
// resolves through /var -> private/var) must not be refused, since
// restore_dir's parent directories are created by ateworker, not by
// anything a compromised worker pod controls.
func TestNewGoferServerAllowsRestoreDirUnderSymlinkedAncestor(t *testing.T) {
	realParent := t.TempDir()
	restoreDir := filepath.Join(realParent, "restore")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeRestoreFile(t, restoreDir, checkpointfiles.StateFileName, []byte("checkpoint"))

	linkedParent := filepath.Join(t.TempDir(), "ancestor-symlink")
	if err := os.Symlink(realParent, linkedParent); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	srv, err := newGoferServer(passthroughConfig(filepath.Join(linkedParent, "restore")), testLogger(t))
	if err != nil {
		t.Fatalf("newGoferServer: %v", err)
	}
	defer srv.Destroy()
	if _, err := srv.OpenRead(checkpointfiles.StateFileName); err != nil {
		t.Errorf("OpenRead through a symlinked ancestor directory (not restore_dir itself) failed: %v", err)
	}
}

func TestOpenReadRefusesNonRegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, checkpointfiles.PagesMetadataFileName), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	srv := newTestServer(t, passthroughConfig(dir))
	if _, err := srv.OpenRead(checkpointfiles.PagesMetadataFileName); err == nil {
		t.Fatal("OpenRead of a directory succeeded, want refusal (regular files only)")
	}
}

func TestOpenReadMissingFile(t *testing.T) {
	dir := t.TempDir()
	srv := newTestServer(t, passthroughConfig(dir))
	_, err := srv.OpenRead(checkpointfiles.PagesMetadataFileName)
	if err == nil {
		t.Fatal("OpenRead of a missing file succeeded, want error")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want wrapping fs.ErrNotExist", err)
	}
}

func TestOpenWriteAlwaysErrors(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	srv := newTestServer(t, passthroughConfig(dir))
	for _, name := range []string{checkpointfiles.StateFileName, checkpointfiles.PagesFileName, "unknown.img"} {
		if _, err := srv.OpenWrite(name); err == nil {
			t.Errorf("OpenWrite(%q) succeeded, want refusal (S5: no writes)", name)
		} else if !errors.Is(err, fs.ErrPermission) {
			t.Errorf("OpenWrite(%q) error = %v, want wrapping fs.ErrPermission", name, err)
		}
	}
}

func TestOpenReadRemoteSeamEndToEnd(t *testing.T) {
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })

	want := bytes.Repeat([]byte("remote-page-bytes-"), 100)
	fake := &fakeRemoteFile{data: want}
	var gotCfg remoteFileConfig
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		gotCfg = cfg
		return fake, nil
	}

	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("checkpoint"))
	writeRestoreFile(t, dir, checkpointfiles.PagesMetadataFileName, []byte("meta"))
	cfg := &config{
		V:          1,
		RestoreDir: dir,
		Socket:     "/var/lib/ate/objectstore-read/read.sock",
		CertSHA256: validCertSHA256,
		Session:    "sess-1",
		Capability: capB64(),
		Files: map[string]lazyFile{
			checkpointfiles.PagesFileName: {
				Data:        "pages.img.zstd",
				Index:       "pages.img.zidx",
				IndexSHA256: validIndexSHA256,
			},
		},
	}
	srv := newTestServer(t, cfg)

	ar, err := srv.OpenRead(checkpointfiles.PagesFileName)
	if err != nil {
		t.Fatalf("OpenRead(pages.img): %v", err)
	}
	if _, ok := ar.(*remoteAsyncReader); !ok {
		t.Errorf("OpenRead(pages.img) returned %T, want *remoteAsyncReader (remote path)", ar)
	}
	got := readAsyncAll(t, ar, len(want))
	if !bytes.Equal(got, want) {
		t.Errorf("remote content = %q, want %q", got, want)
	}
	if !fake.closed {
		t.Errorf("closing the AsyncReader did not close the underlying remoteFile")
	}
	if gotCfg.Name != checkpointfiles.PagesFileName || gotCfg.DataObject != "pages.img.zstd" || gotCfg.IndexObject != "pages.img.zidx" {
		t.Errorf("remoteFileConfig not threaded through correctly: %+v", gotCfg)
	}
	if gotCfg.Session != "sess-1" || gotCfg.Socket != cfg.Socket {
		t.Errorf("remoteFileConfig missing session fields: %+v", gotCfg)
	}

	// The other two files must still come from restore_dir even though the
	// gofer is not in passthrough mode: only pages.img is configured remote.
	arCkpt, err := srv.OpenRead(checkpointfiles.StateFileName)
	if err != nil {
		t.Fatalf("OpenRead(checkpoint.img): %v", err)
	}
	if _, ok := arCkpt.(*stateio.FDReader); !ok {
		t.Errorf("OpenRead(checkpoint.img) returned %T, want local *stateio.FDReader", arCkpt)
	}
	arCkpt.Close()
}

func TestDestroyWritesStats(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	statsPath := filepath.Join(dir, "stats.json")
	cfg := passthroughConfig(dir)
	cfg.StatsPath = statsPath

	srv, err := newGoferServer(cfg, testLogger(t))
	if err != nil {
		t.Fatalf("newGoferServer: %v", err)
	}
	ar, err := srv.OpenRead(checkpointfiles.StateFileName)
	if err != nil {
		t.Fatalf("OpenRead: %v", err)
	}
	ar.Close()
	if _, err := srv.OpenRead("nope.img"); err == nil {
		t.Fatal("expected error")
	}
	srv.Destroy()

	b, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatalf("reading stats file: %v", err)
	}
	if !bytes.Contains(b, []byte(checkpointfiles.StateFileName)) {
		t.Errorf("stats file does not mention %s: %s", checkpointfiles.StateFileName, b)
	}
	// Must never contain a capability (there is none in this passthrough
	// config, but guard against a regression that starts including raw
	// config in stats).
	if bytes.Contains(b, []byte("capability")) {
		t.Errorf("stats file mentions \"capability\": %s", b)
	}

	fi, err := os.Stat(statsPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("stats file mode = %v, want 0600", fi.Mode().Perm())
	}
}

// TestWriteStatsRefusesSymlinkedStatsPath is a regression test for F5:
// before the fix, writeStats wrote through os.WriteFile, which happily
// follows a pre-existing symlink at stats_path. This asserts that a
// symlinked stats_path is refused (the write errors, logged by Destroy) and,
// critically, that the symlink's target is never written to.
func TestWriteStatsRefusesSymlinkedStatsPath(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))

	outsideDir := t.TempDir()
	target := filepath.Join(outsideDir, "someone-elses-file")
	const sentinel = "do not overwrite me"
	if err := os.WriteFile(target, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("writing symlink target: %v", err)
	}
	statsPath := filepath.Join(dir, "stats.json")
	if err := os.Symlink(target, statsPath); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	cfg := passthroughConfig(dir)
	cfg.StatsPath = statsPath
	srv, err := newGoferServer(cfg, testLogger(t))
	if err != nil {
		t.Fatalf("newGoferServer: %v", err)
	}
	srv.Destroy() // writeStats runs here; must not follow the symlink.

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("reading symlink target: %v", err)
	}
	if string(got) != sentinel {
		t.Errorf("symlink target was modified: got %q, want unchanged %q", got, sentinel)
	}
}

// TestWriteFileNoFollowOverwritesExistingRegularFile confirms the F5 fix
// still allows the normal case (stats_path already exists as a plain file
// from a previous write, and must be overwritten - the same path
// TestDestroyWritesStats exercises via a single Destroy, but explicitly
// across two writes here).
func TestWriteFileNoFollowOverwritesExistingRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	if err := writeFileNoFollow(path, []byte("first"), 0o600); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeFileNoFollow(path, []byte("second, shorter overwrite"), 0o600); err != nil {
		t.Fatalf("second write: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading: %v", err)
	}
	if string(got) != "second, shorter overwrite" {
		t.Errorf("content = %q, want the second write's content (and nothing left over from the first)", got)
	}
}

func TestOpenLocalRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, checkpointfiles.StateFileName)
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	srv := newTestServer(t, passthroughConfig(dir))
	if _, err := srv.OpenRead(checkpointfiles.StateFileName); err == nil {
		t.Fatal("OpenRead accepted a FIFO, want non-regular-file error")
	}
}
