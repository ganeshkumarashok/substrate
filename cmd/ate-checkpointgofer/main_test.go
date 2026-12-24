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

// This file is a regression test for F4: main.go's run() - the function that
// actually sequences argv parsing, logging, draining fd 4, reading/unsetting
// ATE_LAZY_RESTORE, hardening, and serving - had zero test coverage. Every
// other piece of this unit was well tested in isolation, but nothing drove
// run() itself as a whole, so a reordering bug like F2 (hardenSelf running
// too late) would have passed the rest of this package's test suite
// untouched.
//
// run() is tested here by re-executing this test binary as a disposable
// child process (the "TestHelperProcessRun" pattern also used by the
// standard library's os/exec tests), rather than calling run() in-process.
// This is deliberate, not incidental: hardenSelf's PR_SET_NO_NEW_PRIVS is
// irreversible for the OS thread that calls it (see hardenSelf's doc comment
// in main.go), and since F2 made hardenSelf unconditionally run() 's first
// statement, every call to run() - including ones exercising failure paths -
// now mutates process-wide state that must never leak into the rest of this
// package's test suite, which shares one process. Each child gets its own
// fresh process and exits immediately after, exactly like the real sidecar
// runsc forks.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

// helperProcessEnv marks a re-exec of this test binary as the helper process
// that actually calls run() (see TestHelperProcessRun); its absence is how
// TestHelperProcessRun recognizes an ordinary `go test` invocation and skips
// instead of doing anything.
const helperProcessEnv = "ATE_CHECKPOINTGOFER_RUN_HELPER"

// helperArgvEnv carries the argv run() should be called with, joined by
// "\x1f" (a byte none of these flag strings ever contain). It travels
// through the environment, not real argv, because the helper process is
// invoked as `<test binary> -test.run=...`, which already owns argv.
const helperArgvEnv = "ATE_CHECKPOINTGOFER_RUN_HELPER_ARGV"

// helperHardenedMarker and helperConfigMarker are the fixed prefixes
// TestHelperProcessRun's testAfterHarden/testAfterConfigRead hooks print to
// stderr, so that the parent test (which captures the child's stderr) can
// assert on run()'s internal sequencing from outside the process it affects.
const (
	helperHardenedMarker = "HELPER-after-harden "
	helperConfigMarker   = "HELPER-after-config-read "
)

// TestHelperProcessRun is not an ordinary test: run only when
// helperProcessEnv is set (by spawnRunHelper below), it calls run() exactly
// as main() would and os.Exits with its return code, instead of letting the
// testing package decide the process's exit status. When helperProcessEnv
// is unset (i.e. this file's tests run normally as part of `go test
// ./...`), it is a no-op (t.Skip).
func TestHelperProcessRun(t *testing.T) {
	if os.Getenv(helperProcessEnv) == "" {
		t.Skip("not running as ate-checkpointgofer's run() helper process")
	}

	// PR_SET_NO_NEW_PRIVS (unlike PR_SET_DUMPABLE, which is process-wide -
	// see hardenSelf's doc comment) is a per-OS-thread Linux attribute, so
	// reading it back below with PR_GET_NO_NEW_PRIVS is only guaranteed to
	// reflect hardenSelf's effect from the exact OS thread that called it;
	// pin this goroutine to one for the rest of this (short-lived, single
	// purpose) process's life.
	runtime.LockOSThread()

	testAfterHarden = func() {
		d, derr := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		n, nerr := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		fmt.Fprintf(os.Stderr, "%sdumpable=%d dumpable_err=%v no_new_privs=%d no_new_privs_err=%v\n",
			helperHardenedMarker, d, derr, n, nerr)
	}
	testAfterConfigRead = func() {
		_, stillSet := os.LookupEnv(configEnvVar)
		fmt.Fprintf(os.Stderr, "%senv_still_set=%v\n", helperConfigMarker, stillSet)
	}

	var argv []string
	if raw := os.Getenv(helperArgvEnv); raw != "" {
		argv = strings.Split(raw, "\x1f")
	}
	os.Exit(run(argv))
}

// helperResult is what spawnRunHelper returns: the started child process,
// its captured stderr (safe to read only after cmd.Wait() returns - see
// os/exec.Cmd's doc on Stdout/Stderr as a plain io.Writer), and, if a socket
// was requested, the client-side *unet.Socket standing in for the sentry's
// end of fd 3.
type helperResult struct {
	cmd    *exec.Cmd
	stderr *bytes.Buffer
	client *unet.Socket // nil unless withClientSocket was passed to spawnRunHelper
}

// spawnRunHelper re-execs this test binary as TestHelperProcessRun, with
// sock-fd/gcs-opts-fd wired to real file descriptors at fd 3/4 via
// cmd.ExtraFiles - exactly where runsc puts them for a real sidecar (spec
// section 4) - and env holding exactly the ATE_LAZY_RESTORE /
// GVISOR_ENFORCE_RELEASE this test wants the child to see (on top of the
// parent's own environment, with any existing value for those two keys
// removed first, so tests are never at the mercy of accidental inheritance).
//
// If withClientSocket is true, fd 3 is one end of a real socket pair and the
// returned helperResult.client is the other end (for the caller to drive a
// real stateipc client against, standing in for the sentry); the child will
// then block serving until the caller closes or DecRefs that client.
// Otherwise fd 3 is /dev/null, which is fine for every test here that never
// reaches the point of actually using it (argv/config failures, all of
// which return before run() ever calls unet.NewSocket).
func spawnRunHelper(t *testing.T, argv []string, env map[string]string, gcsOptsContent []byte, withClientSocket bool) *helperResult {
	t.Helper()

	var sockFile *os.File
	var client *unet.Socket
	if withClientSocket {
		c, s, err := unet.SocketPair(false /* packet */)
		if err != nil {
			t.Fatalf("SocketPair: %v", err)
		}
		fd, err := s.Release()
		if err != nil {
			t.Fatalf("releasing server-side socket fd: %v", err)
		}
		sockFile = os.NewFile(uintptr(fd), "sock")
		client = c
	} else {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatalf("opening %s: %v", os.DevNull, err)
		}
		sockFile = f
	}

	gcsOptsPath := filepath.Join(t.TempDir(), "gcs_opts.json")
	if err := os.WriteFile(gcsOptsPath, gcsOptsContent, 0o600); err != nil {
		t.Fatalf("writing gcs-opts file: %v", err)
	}
	gcsOptsFile, err := os.Open(gcsOptsPath)
	if err != nil {
		t.Fatalf("opening gcs-opts file: %v", err)
	}

	overrides := map[string]string{
		helperProcessEnv: "1",
		helperArgvEnv:    strings.Join(argv, "\x1f"),
	}
	for k, v := range env {
		overrides[k] = v
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessRun$")
	cmd.Env = withEnv(os.Environ(), overrides)
	cmd.ExtraFiles = []*os.File{sockFile, gcsOptsFile} // -> fd 3, fd 4 in the child
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("starting helper process: %v", err)
	}
	// The child has its own, dup'd copies of these after Start(); our copies
	// (and, for sockFile, Go's finalizer for it) would otherwise outlive
	// their usefulness here.
	sockFile.Close()
	gcsOptsFile.Close()

	return &helperResult{cmd: cmd, stderr: &stderr, client: client}
}

// withEnv returns base with any existing entry for a key in overrides
// removed, followed by overrides itself - i.e. ordinary "last write wins"
// semantics implemented by deduplication rather than relying on how a
// particular libc resolves duplicate keys in a process's envp.
func withEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		key, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, dup := overrides[key]; dup {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

// wait waits for the helper process to exit, failing the test (instead of
// hanging it) if it takes more than 30s - generous for a process that should
// exit almost immediately, but enough to not be flaky under a loaded CI
// host. It returns the process's exit code.
func (h *helperResult) wait(t *testing.T) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			return 0
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		t.Fatalf("waiting for helper process: %v", err)
		return -1
	case <-time.After(30 * time.Second):
		h.cmd.Process.Kill()
		t.Fatalf("helper process did not exit within 30s (stderr so far:\n%s)", h.stderr.String())
		return -1
	}
}

// restoreDirForHelper creates a real, on-disk restore_dir (shared with the
// child via its path, not via any IPC - both processes just open it) holding
// all three canonical checkpoint files, and returns its path and the
// ATE_LAZY_RESTORE JSON (passthrough mode) that points to it.
func restoreDirForHelper(t *testing.T) (dir string, lazyRestoreJSON string) {
	t.Helper()
	dir = t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("helper-process checkpoint.img"))
	writeRestoreFile(t, dir, checkpointfiles.PagesMetadataFileName, []byte("helper-process pages_meta.img"))
	writeRestoreFile(t, dir, checkpointfiles.PagesFileName, bytes.Repeat([]byte("Z"), 4096))

	b, err := json.Marshal(&config{V: 1, RestoreDir: dir, Passthrough: true})
	if err != nil {
		t.Fatalf("marshaling config: %v", err)
	}
	return dir, string(b)
}

// realisticHelperArgv mirrors realisticRunscArgv in argv_test.go: a
// representative argv tail, ending in the literal fds this helper actually
// wired up (3, 4).
func realisticHelperArgv(extra ...string) []string {
	args := []string{"--root=/run/containerd/runsc", "--log-format=json"}
	args = append(args, extra...)
	args = append(args, "checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads")
	return args
}

func TestRunEndToEnd(t *testing.T) {
	_, lazyRestoreJSON := restoreDirForHelper(t)
	h := spawnRunHelper(t, realisticHelperArgv(), map[string]string{
		configEnvVar:         lazyRestoreJSON,
		enforceReleaseEnvVar: "SKIP:" + gvisorRelease,
	}, []byte(`{"ignored":"marker only"}`), true /* withClientSocket */)

	client, err := stateipc.NewAsyncFileClient(urpc.NewClient(h.client))
	if err != nil {
		t.Fatalf("NewAsyncFileClient: %v", err)
	}

	ar, err := client.OpenRead(checkpointfiles.StateFileName)
	if err != nil {
		t.Fatalf("client.OpenRead(%s): %v", checkpointfiles.StateFileName, err)
	}
	got := clientReadAll(t, ar, len("helper-process checkpoint.img"), 4096, 4)
	if string(got) != "helper-process checkpoint.img" {
		t.Errorf("content = %q, want %q", got, "helper-process checkpoint.img")
	}
	if err := ar.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	client.DecRef() // closes the urpc client, disconnecting from the child.

	if code := h.wait(t); code != 0 {
		t.Errorf("helper process exit code = %d, want 0\nstderr:\n%s", code, h.stderr.String())
	}

	stderr := h.stderr.String()
	if !strings.Contains(stderr, helperConfigMarker+"env_still_set=false") {
		t.Errorf("stderr does not show ATE_LAZY_RESTORE being unset after it was read; stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, helperHardenedMarker+"dumpable=0") {
		t.Errorf("stderr does not show dumpable=0 after hardenSelf; stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "no_new_privs=1") {
		t.Errorf("stderr does not show no_new_privs=1 after hardenSelf; stderr:\n%s", stderr)
	}
}

// TestRunHardensBeforeAnythingElse is the direct regression test for F2:
// even when every other startup step fails immediately (here: bad argv), the
// helper's stderr must still show that hardenSelf already ran - proving
// hardenSelf is unconditionally run()'s first statement, not something a
// later refactor could accidentally move past a step that can fail first
// (e.g. back to after argv parsing or config reading, both of which used to
// run first).
func TestRunHardensBeforeAnythingElse(t *testing.T) {
	h := spawnRunHelper(t, []string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4"} /* missing -allow-checkpoint-reads */, map[string]string{
		enforceReleaseEnvVar: "SKIP:" + gvisorRelease,
	}, nil, false /* withClientSocket */)

	if code := h.wait(t); code != 1 {
		t.Errorf("exit code = %d, want 1 (bad argv)", code)
	}
	stderr := h.stderr.String()
	if !strings.Contains(stderr, helperHardenedMarker+"dumpable=0") || !strings.Contains(stderr, "no_new_privs=1") {
		t.Errorf("stderr does not show hardening took effect before the (immediate) argv failure; stderr:\n%s", stderr)
	}
	// Argv parsing failed before config was ever touched, so the
	// after-config-read hook must not have fired at all.
	if strings.Contains(stderr, helperConfigMarker) {
		t.Errorf("after-config-read hook fired despite argv failing first; stderr:\n%s", stderr)
	}
}

func TestRunFailsOnMissingAllowCheckpointReads(t *testing.T) {
	h := spawnRunHelper(t, []string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4"}, map[string]string{
		enforceReleaseEnvVar: "SKIP:" + gvisorRelease,
	}, nil, false)
	if code := h.wait(t); code != 1 {
		t.Errorf("exit code = %d, want 1 (missing -allow-checkpoint-reads)", code)
	}
}

func TestRunFailsOnMissingEnvVar(t *testing.T) {
	_, _ = restoreDirForHelper(t) // unused: ATE_LAZY_RESTORE is deliberately left unset below.
	h := spawnRunHelper(t, realisticHelperArgv(), map[string]string{
		enforceReleaseEnvVar: "SKIP:" + gvisorRelease,
		// configEnvVar deliberately omitted: this is the "missing env var"
		// case, and withEnv (via spawnRunHelper) guarantees it isn't
		// inherited from this test process either.
	}, nil, false)

	if code := h.wait(t); code != 1 {
		t.Errorf("exit code = %d, want 1 (ATE_LAZY_RESTORE not set)", code)
	}
	// Even on this failure path, the (empty/unset) env var must have been
	// through the same unset-after-read step as any other run.
	if !strings.Contains(h.stderr.String(), helperConfigMarker+"env_still_set=false") {
		t.Errorf("after-config-read hook did not fire, or showed the env var still set; stderr:\n%s", h.stderr.String())
	}
}

// TestRunFailsOnGVisorReleaseMismatch is the wiring-level regression test
// for F1: GVISOR_ENFORCE_RELEASE is checked (release_test.go unit-tests
// checkGVisorRelease directly) *and* actually consulted by run() itself.
func TestRunFailsOnGVisorReleaseMismatch(t *testing.T) {
	_, lazyRestoreJSON := restoreDirForHelper(t)
	h := spawnRunHelper(t, realisticHelperArgv(), map[string]string{
		configEnvVar:         lazyRestoreJSON,
		enforceReleaseEnvVar: "a-release-this-binary-was-not-built-against",
	}, nil, false)

	if code := h.wait(t); code != 1 {
		t.Errorf("exit code = %d, want 1 (GVISOR_ENFORCE_RELEASE mismatch)", code)
	}
}

// TestRunOversizedGCSOptsFDStillServes demonstrates that an oversized fd-4
// file does not, by design, prevent ate-checkpointgofer from serving:
// maxGCSOptsBytes (main.go) only bounds the *cost* of draining fd 4 (whose
// content is untrusted and never parsed - spec section 4), not whether fd 4
// "looks legitimate". A run() that failed closed here would be refusing a
// perfectly fine restore over a marker file whose size and content are both
// irrelevant to it.
func TestRunOversizedGCSOptsFDStillServes(t *testing.T) {
	_, lazyRestoreJSON := restoreDirForHelper(t)
	oversized := bytes.Repeat([]byte("x"), maxGCSOptsBytes+(1<<20)) // 1 MiB past the cap.
	h := spawnRunHelper(t, realisticHelperArgv(), map[string]string{
		configEnvVar:         lazyRestoreJSON,
		enforceReleaseEnvVar: "SKIP:" + gvisorRelease,
	}, oversized, true)

	client, err := stateipc.NewAsyncFileClient(urpc.NewClient(h.client))
	if err != nil {
		t.Fatalf("NewAsyncFileClient: %v", err)
	}
	ar, err := client.OpenRead(checkpointfiles.StateFileName)
	if err != nil {
		t.Fatalf("client.OpenRead(%s): %v", checkpointfiles.StateFileName, err)
	}
	if err := ar.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	client.DecRef()

	if code := h.wait(t); code != 0 {
		t.Errorf("exit code = %d, want 0 (an oversized, ignored fd-4 file must not fail startup); stderr:\n%s", code, h.stderr.String())
	}
}
