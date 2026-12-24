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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"go.ate.dev/substrate/internal/proto/ateworkerpb"
)

// --- verifyCheckpointGoferBinary ---

func TestVerifyCheckpointGoferBinary(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "ate-checkpointgofer")
	if err := os.WriteFile(goodPath, []byte("#!/bin/true\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	notExecPath := filepath.Join(dir, "not-exec")
	if err := os.WriteFile(notExecPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirPath := filepath.Join(dir, "a-directory")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		path    string
		wantErr string
	}{
		{name: "unset", path: "", wantErr: "unset"},
		{name: "missing", path: filepath.Join(dir, "does-not-exist"), wantErr: "no such file"},
		{name: "not executable", path: notExecPath, wantErr: "not executable"},
		{name: "a directory", path: dirPath, wantErr: "not a regular file"},
		{name: "good", path: goodPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyCheckpointGoferBinary(tc.path)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("verifyCheckpointGoferBinary(%q) = %v, want nil", tc.path, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("verifyCheckpointGoferBinary(%q) = %v, want an error containing %q", tc.path, err, tc.wantErr)
			}
		})
	}
}

// --- gvisorBinDir ---

func TestGvisorBinDir(t *testing.T) {
	t.Run("directly next to runscPath", func(t *testing.T) {
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		if err := os.MkdirAll(filepath.Join(binDir, "gvisor-bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		runscPath := filepath.Join(binDir, "runsc")
		if err := os.WriteFile(runscPath, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}

		got, err := gvisorBinDir(runscPath)
		if err != nil {
			t.Fatalf("gvisorBinDir: %v", err)
		}
		if want := filepath.Join(binDir, "gvisor-bin"); got != want {
			t.Errorf("gvisorBinDir(%q) = %q, want %q", runscPath, got, want)
		}
	})

	t.Run("resolved through a symlink when there is no gvisor-bin next to the link", func(t *testing.T) {
		root := t.TempDir()
		actualDir := filepath.Join(root, "actual")
		if err := os.MkdirAll(filepath.Join(actualDir, "gvisor-bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		actualRunsc := filepath.Join(actualDir, "runsc")
		if err := os.WriteFile(actualRunsc, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
		linkedDir := filepath.Join(root, "bin")
		if err := os.Mkdir(linkedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkedRunsc := filepath.Join(linkedDir, "runsc")
		if err := os.Symlink(actualRunsc, linkedRunsc); err != nil {
			t.Fatal(err)
		}

		got, err := gvisorBinDir(linkedRunsc)
		if err != nil {
			t.Fatalf("gvisorBinDir: %v", err)
		}
		if want := filepath.Join(actualDir, "gvisor-bin"); got != want {
			t.Errorf("gvisorBinDir(%q) = %q, want %q", linkedRunsc, got, want)
		}
	})

	t.Run("unresolvable path", func(t *testing.T) {
		root := t.TempDir()
		if _, err := gvisorBinDir(filepath.Join(root, "does-not-exist", "runsc")); err == nil {
			t.Error("gvisorBinDir() = nil error, want one naming the unresolvable path")
		}
	})
}

// --- ensureLazyRestoreDir ---

func TestEnsureLazyRestoreDir(t *testing.T) {
	t.Run("fresh execution-unique dir", func(t *testing.T) {
		lazyRunDir := filepath.Join(t.TempDir(), "ate-lazy")
		dir, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1")
		if err != nil {
			t.Fatalf("ensureLazyRestoreDir: %v", err)
		}
		if want := filepath.Join(lazyRunDir, "actor-a", "exec-1"); dir != want {
			t.Errorf("ensureLazyRestoreDir() = %q, want %q", dir, want)
		}
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			t.Fatalf("stat(%q) = %v, %v; want a directory", dir, fi, err)
		}
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Errorf("mode = %v, want 0700", perm)
		}
	})

	t.Run("sibling activations do not disturb each other", func(t *testing.T) {
		lazyRunDir := filepath.Join(t.TempDir(), "ate-lazy")
		d1, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1")
		if err != nil {
			t.Fatalf("ensureLazyRestoreDir exec-1: %v", err)
		}
		d2, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-2")
		if err != nil {
			t.Fatalf("ensureLazyRestoreDir exec-2: %v", err)
		}
		if err := os.WriteFile(filepath.Join(d2, "sentinel"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Delayed cleanup of exec-1 must never remove exec-2.
		if err := (&lazyRestoreSetup{dir: d1}).cleanup(); err != nil {
			t.Fatalf("cleanup exec-1: %v", err)
		}
		if _, err := os.Stat(filepath.Join(d2, "sentinel")); err != nil {
			t.Fatalf("sibling exec-2 disturbed by exec-1 cleanup: %v", err)
		}
		if err := (&lazyRestoreSetup{dir: d2}).cleanup(); err != nil {
			t.Fatalf("cleanup exec-2: %v", err)
		}
		if _, err := os.Stat(filepath.Join(lazyRunDir, "actor-a")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("empty actor parent should be removed once last execution cleans up: %v", err)
		}
	})

	t.Run("refuses a symlinked lazyRunDir", func(t *testing.T) {
		root := t.TempDir()
		real := filepath.Join(root, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		lazyRunDir := filepath.Join(root, "ate-lazy")
		if err := os.Symlink(real, lazyRunDir); err != nil {
			t.Fatal(err)
		}
		if _, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("ensureLazyRestoreDir() = %v, want an error naming the symlink", err)
		}
	})

	t.Run("refuses a symlinked actor directory", func(t *testing.T) {
		lazyRunDir := t.TempDir()
		elsewhere := t.TempDir()
		if err := os.Symlink(elsewhere, filepath.Join(lazyRunDir, "actor-a")); err != nil {
			t.Fatal(err)
		}
		if _, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("ensureLazyRestoreDir() = %v, want an error naming the symlink", err)
		}
	})

	t.Run("refuses an actor path that is a plain file", func(t *testing.T) {
		lazyRunDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(lazyRunDir, "actor-a"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1"); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("ensureLazyRestoreDir() = %v, want an error naming it not a directory", err)
		}
	})

	t.Run("clears a stale leftover directory for same execution", func(t *testing.T) {
		lazyRunDir := t.TempDir()
		stale := filepath.Join(lazyRunDir, "actor-a", "exec-1")
		if err := os.MkdirAll(filepath.Join(stale, "sidecars"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stale, "stats.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}

		dir, err := ensureLazyRestoreDir(lazyRunDir, "actor-a", "exec-1")
		if err != nil {
			t.Fatalf("ensureLazyRestoreDir: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("recreated dir has %d entries, want 0 (stale contents not cleared): %v", len(entries), entries)
		}
	})
}

// --- buildSidecarsDir ---

func TestBuildSidecarsDir(t *testing.T) {
	root := t.TempDir()
	realBinDir := filepath.Join(root, "gvisor-bin")
	if err := os.Mkdir(realBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"runsc-metric-server", "checkpointgofer", "gvisor_sentry", "gvisor-sentry-prewarmer", "runsc-fd-parking", "gvisor-proc-umounter"} {
		if err := os.WriteFile(filepath.Join(realBinDir, name), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	goferPath := filepath.Join(root, "ate-checkpointgofer")
	if err := os.WriteFile(goferPath, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	sidecarsDir, err := buildSidecarsDir(dir, realBinDir, goferPath)
	if err != nil {
		t.Fatalf("buildSidecarsDir: %v", err)
	}
	if want := filepath.Join(dir, "sidecars"); sidecarsDir != want {
		t.Errorf("buildSidecarsDir() = %q, want %q", sidecarsDir, want)
	}
	if fi, err := os.Stat(sidecarsDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("sidecarsDir stat = %v, %v; want mode 0700", fi, err)
	}

	// Every real entry except "checkpointgofer" links straight to the real
	// binary of the same name.
	for _, name := range []string{"runsc-metric-server", "gvisor_sentry", "gvisor-sentry-prewarmer", "runsc-fd-parking", "gvisor-proc-umounter"} {
		target, err := os.Readlink(filepath.Join(sidecarsDir, name))
		if err != nil {
			t.Errorf("readlink(%q): %v", name, err)
			continue
		}
		if want := filepath.Join(realBinDir, name); target != want {
			t.Errorf("sidecar %q -> %q, want %q", name, target, want)
		}
	}
	// "checkpointgofer" always links to goferPath, overriding whatever the
	// real directory had by that name.
	target, err := os.Readlink(filepath.Join(sidecarsDir, "checkpointgofer"))
	if err != nil {
		t.Fatalf("readlink(checkpointgofer): %v", err)
	}
	if target != goferPath {
		t.Errorf("sidecar checkpointgofer -> %q, want %q (the gofer, not the real binary)", target, goferPath)
	}

	entries, err := os.ReadDir(sidecarsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Errorf("sidecarsDir has %d entries, want 6 (one per real entry, with checkpointgofer counted once): %v", len(entries), entries)
	}
}

// TestBuildSidecarsDirWithoutRealCheckpointGofer: the real gvisor-bin
// directory need not even contain a "checkpointgofer" entry - the symlink to
// our own gofer is always created regardless.
func TestBuildSidecarsDirWithoutRealCheckpointGofer(t *testing.T) {
	root := t.TempDir()
	realBinDir := filepath.Join(root, "gvisor-bin")
	if err := os.Mkdir(realBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realBinDir, "gvisor_sentry"), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	goferPath := filepath.Join(root, "ate-checkpointgofer")

	dir := t.TempDir()
	sidecarsDir, err := buildSidecarsDir(dir, realBinDir, goferPath)
	if err != nil {
		t.Fatalf("buildSidecarsDir: %v", err)
	}
	target, err := os.Readlink(filepath.Join(sidecarsDir, "checkpointgofer"))
	if err != nil || target != goferPath {
		t.Errorf("sidecar checkpointgofer -> %q, %v; want %q, nil", target, err, goferPath)
	}
}

// --- writeLazyRestoreMarker ---

func TestWriteLazyRestoreMarker(t *testing.T) {
	t.Run("creates a 0600 marker with valid JSON content", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "gcs_opts.json")
		if err := writeLazyRestoreMarker(path); err != nil {
			t.Fatalf("writeLazyRestoreMarker: %v", err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("mode = %v, want 0600", perm)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(b) {
			t.Errorf("marker content %q is not valid JSON", b)
		}
	})

	t.Run("refuses a pre-existing regular file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "gcs_opts.json")
		if err := os.WriteFile(path, []byte("pre-existing"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeLazyRestoreMarker(path); err == nil {
			t.Error("writeLazyRestoreMarker() = nil, want an error (O_EXCL)")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != "pre-existing" {
			t.Errorf("pre-existing file was modified: %q, %v", got, err)
		}
	})

	t.Run("refuses a symlink, dangling or not", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "elsewhere")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "gcs_opts.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := writeLazyRestoreMarker(link); err == nil {
			t.Error("writeLazyRestoreMarker() = nil, want an error (O_NOFOLLOW)")
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != "x" {
			t.Errorf("symlink target was modified: %q, %v", got, err)
		}
	})
}

// --- buildLazyRestoreEnv ---

// strictLazyRestoreConfig is a byte-for-byte copy of
// cmd/ate-checkpointgofer/config.go's config shape, decoded with the same
// json.Decoder.DisallowUnknownFields discipline that package's parseConfig
// uses, so this test fails if buildLazyRestoreEnv and that package's
// contract ever drift apart (an extra, missing, or renamed field).
type strictLazyRestoreConfig struct {
	V          int    `json:"v"`
	RestoreDir string `json:"restore_dir"`
	Socket     string `json:"socket"`
	CertSHA256 string `json:"cert_sha256"`
	Session    string `json:"session"`
	Capability string `json:"capability"`
	Files      map[string]struct {
		Data        string `json:"data"`
		Index       string `json:"index"`
		IndexSHA256 string `json:"index_sha256"`
	} `json:"files"`
	StatsPath string `json:"stats_path"`
}

func TestBuildLazyRestoreEnv(t *testing.T) {
	lazy := &ateworkerpb.LazyRestore{
		SessionId:        "sess-123",
		Capability:       bytes.Repeat([]byte{0x11}, 32),
		SocketPath:       "/var/lib/ate/objectstore-read/read.sock",
		ServerCertSha256: bytes.Repeat([]byte{0x22}, 32),
		Files: map[string]*ateworkerpb.LazyFile{
			"pages.img": {DataObject: "pages.img.zstd", IndexObject: "pages.img.zidx", IndexSha256: strings.Repeat("ab", 32)},
		},
	}
	env, err := buildLazyRestoreEnv("/run/ate-lazy/actor-a/sidecars", "/node/actors/actor-a/restore-state", "/run/ate-lazy/actor-a/stats.json", lazy)
	if err != nil {
		t.Fatalf("buildLazyRestoreEnv: %v", err)
	}
	if len(env) != 2 {
		t.Fatalf("buildLazyRestoreEnv() has %d entries, want 2: %v", len(env), env)
	}
	if want := "GVISOR_SIDECAR_BINARIES_DIR=/run/ate-lazy/actor-a/sidecars"; env[0] != want {
		t.Errorf("env[0] = %q, want %q", env[0], want)
	}
	if !strings.HasPrefix(env[1], "ATE_LAZY_RESTORE=") {
		t.Fatalf("env[1] = %q, want an ATE_LAZY_RESTORE= prefix", env[1])
	}
	raw := strings.TrimPrefix(env[1], "ATE_LAZY_RESTORE=")

	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg strictLazyRestoreConfig
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("ATE_LAZY_RESTORE does not decode against ate-checkpointgofer's config shape: %v\nvalue: %s", err, raw)
	}

	if cfg.V != 1 {
		t.Errorf("v = %d, want 1", cfg.V)
	}
	if cfg.RestoreDir != "/node/actors/actor-a/restore-state" {
		t.Errorf("restore_dir = %q", cfg.RestoreDir)
	}
	if cfg.Socket != lazy.GetSocketPath() {
		t.Errorf("socket = %q, want %q", cfg.Socket, lazy.GetSocketPath())
	}
	if cfg.CertSHA256 != hex.EncodeToString(lazy.GetServerCertSha256()) {
		t.Errorf("cert_sha256 = %q", cfg.CertSHA256)
	}
	if cfg.Session != "sess-123" {
		t.Errorf("session = %q", cfg.Session)
	}
	gotCap, err := base64.RawURLEncoding.DecodeString(cfg.Capability)
	if err != nil || !bytes.Equal(gotCap, lazy.GetCapability()) {
		t.Errorf("capability decodes to %x, %v; want %x, nil", gotCap, err, lazy.GetCapability())
	}
	if cfg.StatsPath != "/run/ate-lazy/actor-a/stats.json" {
		t.Errorf("stats_path = %q", cfg.StatsPath)
	}
	lf, ok := cfg.Files["pages.img"]
	if !ok {
		t.Fatalf("files has no pages.img entry: %+v", cfg.Files)
	}
	if lf.Data != "pages.img.zstd" || lf.Index != "pages.img.zidx" || lf.IndexSHA256 != strings.Repeat("ab", 32) {
		t.Errorf("files[pages.img] = %+v", lf)
	}
}

// --- prepareLazyRestore / lazyRestoreSetup ---

// lazyPrepFixture builds a realistic, self-consistent set of directories for
// prepareLazyRestore: a fake runsc binary next to a gvisor-bin directory, a
// usable gofer binary, and an empty restore directory.
type lazyPrepFixture struct {
	lazyRunDir string
	goferPath  string
	runscPath  string
	restoreDir string
}

func newLazyPrepFixture(t *testing.T) lazyPrepFixture {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(filepath.Join(binDir, "gvisor-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "gvisor-bin", "gvisor_sentry"), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	runscPath := filepath.Join(binDir, "runsc")
	if err := os.WriteFile(runscPath, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	goferPath := filepath.Join(root, "ate-checkpointgofer")
	if err := os.WriteFile(goferPath, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	restoreDir := filepath.Join(root, "restore-state")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return lazyPrepFixture{
		lazyRunDir: filepath.Join(root, "ate-lazy"),
		goferPath:  goferPath,
		runscPath:  runscPath,
		restoreDir: restoreDir,
	}
}

func TestPrepareLazyRestoreSuccess(t *testing.T) {
	f := newLazyPrepFixture(t)
	lazy := &ateworkerpb.LazyRestore{
		SessionId: "sess-1", Capability: bytes.Repeat([]byte{0x33}, 32), SocketPath: "/sock", ServerCertSha256: bytes.Repeat([]byte{0x44}, 32),
		Files: map[string]*ateworkerpb.LazyFile{"pages.img": {DataObject: "pages.img.zstd", IndexObject: "pages.img.zidx", IndexSha256: strings.Repeat("cd", 32)}},
	}

	setup, err := prepareLazyRestore(f.lazyRunDir, f.goferPath, "actor-a", "exec-1", f.runscPath, f.restoreDir, lazy)
	if err != nil {
		t.Fatalf("prepareLazyRestore: %v", err)
	}
	if _, err := os.Stat(setup.markerPath); err != nil {
		t.Errorf("marker not written: %v", err)
	}
	if want := filepath.Join(f.restoreDir, "gcs_opts.json"); setup.markerPath != want {
		t.Errorf("markerPath = %q, want %q", setup.markerPath, want)
	}
	if _, err := os.Stat(filepath.Join(setup.dir, "sidecars")); err != nil {
		t.Errorf("sidecars dir not built: %v", err)
	}
	if len(setup.restoreEnv) != 2 {
		t.Errorf("restoreEnv has %d entries, want 2: %v", len(setup.restoreEnv), setup.restoreEnv)
	}

	// removeMarker is idempotent.
	if err := setup.removeMarker(); err != nil {
		t.Errorf("removeMarker: %v", err)
	}
	if err := setup.removeMarker(); err != nil {
		t.Errorf("removeMarker (second call): %v", err)
	}
	if _, err := os.Stat(setup.markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("marker still present after removeMarker: %v", err)
	}

	// cleanup removes the whole directory, and is itself idempotent.
	if err := setup.cleanup(); err != nil {
		t.Errorf("cleanup: %v", err)
	}
	if _, err := os.Stat(setup.dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lazy restore dir still present after cleanup: %v", err)
	}
	if err := setup.cleanup(); err != nil {
		t.Errorf("cleanup (second call): %v", err)
	}
}

func TestPrepareLazyRestoreFailsClosedOnBadGoferPath(t *testing.T) {
	f := newLazyPrepFixture(t)
	if _, err := prepareLazyRestore(f.lazyRunDir, filepath.Join(f.goferPath, "does-not-exist"), "actor-a", "exec-1", f.runscPath, f.restoreDir, &ateworkerpb.LazyRestore{}); err == nil {
		t.Fatal("prepareLazyRestore() = nil error, want one for a bad gofer path")
	}
	// Fails before ever touching the filesystem: no actor directory left
	// behind.
	if _, err := os.Stat(filepath.Join(f.lazyRunDir, "actor-a")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("actor directory present after an early failure: %v", err)
	}
}

func TestPrepareLazyRestoreCleansUpOnMarkerFailure(t *testing.T) {
	f := newLazyPrepFixture(t)
	// A pre-existing gcs_opts.json (e.g. left over from a bug elsewhere)
	// makes the marker write fail (O_EXCL).
	if err := os.WriteFile(filepath.Join(f.restoreDir, "gcs_opts.json"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	lazy := &ateworkerpb.LazyRestore{Files: map[string]*ateworkerpb.LazyFile{}}
	if _, err := prepareLazyRestore(f.lazyRunDir, f.goferPath, "actor-a", "exec-1", f.runscPath, f.restoreDir, lazy); err == nil {
		t.Fatal("prepareLazyRestore() = nil error, want one for a pre-existing marker")
	}
	if _, err := os.Stat(filepath.Join(f.lazyRunDir, "actor-a")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("actor directory left behind after a marker failure: %v", err)
	}
	// The pre-existing marker itself is untouched.
	got, err := os.ReadFile(filepath.Join(f.restoreDir, "gcs_opts.json"))
	if err != nil || string(got) != "stale" {
		t.Errorf("pre-existing marker modified: %q, %v", got, err)
	}
}

// --- lazyRestoreSetup.readStats ---

func TestLazyRestoreSetupReadStats(t *testing.T) {
	t.Run("valid stats file", func(t *testing.T) {
		dir := t.TempDir()
		setup := &lazyRestoreSetup{statsPath: filepath.Join(dir, "stats.json")}
		want := `{"version":"v1","files":{"pages.img":{"source":"remote","opened":true}}}`
		if err := os.WriteFile(setup.statsPath, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		got, ok := setup.readStats()
		if !ok {
			t.Fatal("readStats() ok = false, want true")
		}
		if string(got) != want {
			t.Errorf("readStats() = %s, want %s", got, want)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		setup := &lazyRestoreSetup{statsPath: filepath.Join(t.TempDir(), "absent.json")}
		if _, ok := setup.readStats(); ok {
			t.Error("readStats() ok = true for a missing file")
		}
	})

	t.Run("oversized file rejected", func(t *testing.T) {
		dir := t.TempDir()
		setup := &lazyRestoreSetup{statsPath: filepath.Join(dir, "stats.json")}
		big := make([]byte, maxGoferStatsBytes+1)
		for i := range big {
			big[i] = ' '
		}
		if err := os.WriteFile(setup.statsPath, big, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := setup.readStats(); ok {
			t.Error("readStats() ok = true for an oversized file")
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "elsewhere.json")
		if err := os.WriteFile(target, []byte(`{"a":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		statsPath := filepath.Join(dir, "stats.json")
		if err := os.Symlink(target, statsPath); err != nil {
			t.Fatal(err)
		}
		setup := &lazyRestoreSetup{statsPath: statsPath}
		if _, ok := setup.readStats(); ok {
			t.Error("readStats() ok = true for a symlink (O_NOFOLLOW should have refused it)")
		}
	})

	t.Run("invalid JSON rejected", func(t *testing.T) {
		dir := t.TempDir()
		setup := &lazyRestoreSetup{statsPath: filepath.Join(dir, "stats.json")}
		if err := os.WriteFile(setup.statsPath, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := setup.readStats(); ok {
			t.Error("readStats() ok = true for invalid JSON")
		}
	})
}

// Confirms the O_NOFOLLOW constant this file relies on actually exists in
// the vendored golang.org/x/sys/unix build used here (a compile-time
// guarantee would be nicer, but this still catches an accidental import
// drift at test time on the one platform this package ever builds for).
func TestLazyRestoreUsesRealONoFollow(t *testing.T) {
	if unix.O_NOFOLLOW == 0 {
		t.Fatal("unix.O_NOFOLLOW is 0; the symlink-refusal flags in this file would be no-ops")
	}
}
