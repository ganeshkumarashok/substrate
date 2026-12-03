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

// Command ate-checkpointgofer is the Substrate "checkpoint gofer" sidecar
// (spec section 4): a process runsc forks (as "runsc-checkpointgofer", from
// GVISOR_SIDECAR_BINARIES_DIR) when a restore directory contains a
// gcs_opts.json marker file, which serves the sentry's three checkpoint
// files (checkpoint.img, pages_meta.img, pages.img) over a URPC socket
// (fd 3) instead of the sentry opening them directly. In passthrough mode
// (this unit), all three come from restore_dir; a remote mode (fetching
// pages.img lazily and on demand from the object-store plugin) is left as a
// seam for the integration phase - see remote.go.
//
// ate-checkpointgofer always fails closed (S7): any problem with argv,
// configuration, or local setup exits non-zero before the socket is ever
// served, so a restore that can't be served safely fails instead of running
// with a silently degraded gofer.
package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

// maxGCSOptsBytes bounds how much of fd 4 ate-checkpointgofer will read
// before discarding it. Its content is untrusted (it lives on shared disk)
// and is never parsed (spec section 4); this cap only bounds the cost of
// draining it.
const maxGCSOptsBytes = 16 << 20 // 16 MiB

func main() {
	os.Exit(run(os.Args[1:]))
}

// testAfterHarden and testAfterConfigRead are test-only instrumentation
// seams, in the same spirit as newRemoteFile in remote.go: no-ops in
// production, overridden only by a disposable helper subprocess in
// main_test.go (see TestHelperProcessRun) so that tests can observe run()'s
// internal sequencing - specifically, that hardenSelf has already taken
// effect and that ATE_LAZY_RESTORE has already been unset - without adding
// any permanent instrumentation to the hot path.
var (
	testAfterHarden     = func() {}
	testAfterConfigRead = func() {}
)

// run contains main's logic as a function returning an exit code, so tests
// can exercise argv/config/hardening handling without calling os.Exit.
//
// hardenSelf is deliberately the first thing run does (S1, S8; see its own
// doc comment and F2 in the worktree's review history): it has no dependency
// on argv, on fd 4's untrusted content, or on the capability in
// ATE_LAZY_RESTORE, and every one of those is handled after it specifically
// so that none of them can ever execute during the window before this
// process is hardened. Moving any of parseArgv/discardFD/config-reading
// ahead of hardenSelf again would silently reopen that window; see
// TestRunHardensBeforeAnythingElse in main_test.go, which fails without this
// ordering.
func run(args []string) int {
	if err := hardenSelf(); err != nil {
		// No logger exists yet (it needs gflags.logFD, from argv, which this
		// process deliberately has not parsed yet - see above), so this one
		// failure mode is reported to stderr directly rather than through
		// the normal logging path.
		fmt.Fprintf(os.Stderr, "ate-checkpointgofer: hardening: %v\n", err)
		return 1
	}
	testAfterHarden()

	gflags, cflags, err := parseArgv(args)
	// The logger is set up before anything else that can fail, so every
	// subsequent failure (however fatal) is still reported somewhere other
	// than a process that silently exited non-zero.
	logger := newLogger(gflags.logFD)
	if err != nil {
		logger.Printf("argv: %v", err)
		return 1
	}

	logger.Printf("ate-checkpointgofer %s starting (gvisor %s, release %s)", version, gvisorModuleVersion(), gvisorRelease)

	if err := checkGVisorRelease(os.Getenv(enforceReleaseEnvVar), logger); err != nil {
		logger.Printf("%v", err)
		return 1
	}

	if err := discardFD(cflags.gcsOptsFD); err != nil {
		logger.Printf("reading gcs-opts fd %d: %v", cflags.gcsOptsFD, err)
		return 1
	}

	rawCfg := os.Getenv(configEnvVar)
	os.Unsetenv(configEnvVar)
	cfg, err := parseConfig(rawCfg)
	rawCfg = "" // best-effort: drop our only reference to the decoded JSON string.
	testAfterConfigRead()
	if err != nil {
		logger.Printf("config: %v", err)
		return 1
	}

	sock, err := unet.NewSocket(cflags.sockFD)
	if err != nil {
		logger.Printf("wrapping sock-fd %d: %v", cflags.sockFD, err)
		return 1
	}

	srv, err := newGoferServer(cfg, logger)
	if err != nil {
		logger.Printf("starting server: %v", err)
		sock.Close()
		return 1
	}

	afs, err := stateipc.NewAsyncFileServer(srv)
	if err != nil {
		logger.Printf("starting stateipc server: %v", err)
		srv.Destroy()
		sock.Close()
		return 1
	}

	rpcServer := urpc.NewServer()
	rpcServer.Register(afs)

	logger.Printf("serving restore_dir=%q passthrough=%v", cfg.RestoreDir, cfg.passthrough())
	if err := rpcServer.Handle(sock); err != nil {
		// The sentry disconnecting (restore finished, or the sandbox was
		// killed) surfaces here as an error from Handle; this is the normal
		// shutdown path, not a failure of ate-checkpointgofer itself.
		logger.Printf("client connection ended: %v", err)
	}
	// Stop runs afs.Stop(), which shuts down any still-open files (there
	// should be none, since Handle only returns after the single client
	// disconnects) and then calls srv.Destroy().
	rpcServer.Stop(10 * time.Second)

	logger.Printf("ate-checkpointgofer exiting")
	return 0
}

// newLogger returns a logger writing to logFD if it names a valid,
// already-open file descriptor, or to stderr otherwise (which fds 0-2 make
// /dev/null unless runsc redirected them - see spec section 4 background).
// It never logs anything about the capability (S1, S8); see config.go and
// server.go, which take care that no error or log message ever includes it.
func newLogger(logFD int) *log.Logger {
	var w io.Writer = os.Stderr
	if logFD >= 0 {
		w = os.NewFile(uintptr(logFD), "ate-checkpointgofer.log")
	}
	return log.New(w, "ate-checkpointgofer: ", log.LstdFlags|log.Lmicroseconds|log.Lmsgprefix)
}

// discardFD reads and discards fd's contents (spec section 4: "fd 4 is read
// and discarded (its file lives on shared disk: untrusted)"), then closes
// it. It is bounded by maxGCSOptsBytes so that a maliciously large file
// cannot make startup block indefinitely; the file's role is purely to mark
// that runsc believes a checkpoint gofer configuration exists; its content
// is unused.
func discardFD(fd int) error {
	f := os.NewFile(uintptr(fd), "gcs_opts.json")
	defer f.Close()
	_, err := io.CopyN(io.Discard, f, maxGCSOptsBytes)
	if err != nil && err != io.EOF {
		return fmt.Errorf("discarding fd %d: %w", fd, err)
	}
	return nil
}

// hardenSelf applies the process hygiene required by spec section 4 / S5:
// no_new_privs (so this process, which already runs with no meaningful
// privileges, cannot gain any through a future exec it never performs), and
// non-dumpable (so a core dump or /proc/<pid>/mem read by another process in
// the same pid/user namespace cannot recover the capability from memory).
//
// Callers must run this before doing anything else - in particular, before
// argv is parsed, before fd 4 is drained, and before ATE_LAZY_RESTORE (which
// embeds the capability) is ever read from the environment - since the
// non-dumpable state is what makes that capability unrecoverable from this
// process's memory by another same-uid process; every instruction that runs
// before hardenSelf is called is, by definition, outside that protection.
// See run() in main.go, which calls this as its first statement.
func hardenSelf() error {
	if err := setNoNewPrivsAllThreads(); err != nil {
		return err
	}
	// PR_SET_DUMPABLE, unlike PR_SET_NO_NEW_PRIVS, is a process-wide
	// attribute (prctl(2)): one call affects every thread, present and
	// future, so this needs no AllThreadsSyscall treatment of its own.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", err)
	}
	return nil
}

// setNoNewPrivsAllThreads sets PR_SET_NO_NEW_PRIVS on every OS thread this
// process currently has, not just the one running this goroutine.
// no_new_privs is a per-thread attribute (prctl(2): "the no_new_privs
// attribute is... inherited across fork(2)... but is reset on... a thread
// created by clone(2) does inherit the setting"; in practice distinct Go
// runtime threads can each need it set independently) - a plain
// unix.Prctl(PR_SET_NO_NEW_PRIVS, ...) call only hardens whichever thread
// happens to run it, leaving any OS thread the Go runtime later creates (to
// service a blocking syscall, for example) unprotected. That gap is what a
// prior review of this unit flagged.
//
// syscall.AllThreadsSyscall (Go 1.16+) runs the syscall on every thread the
// runtime currently has and locks the thread set for the duration, so no
// thread created concurrently can race past it unhardened. It requires
// CGO_ENABLED=0: with cgo, C code can create threads the Go runtime does not
// track, which AllThreadsSyscall cannot reach, so it refuses outright
// (ENOTSUP) rather than silently applying only to Go's own threads. This
// binary is always built with CGO_ENABLED=0 (hack/build-checkpointgofer.sh,
// and the nested module pulls in no cgo dependency), so that refusal should
// never trigger in production; the explicit error here is so that a build
// that somehow re-enables cgo fails loudly instead of quietly reverting to
// single-thread hardening.
func setNoNewPrivsAllThreads() error {
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, uintptr(unix.PR_SET_NO_NEW_PRIVS), 1, 0)
	if errno == 0 {
		return nil
	}
	if errno == syscall.ENOTSUP {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) across all threads: %w (this binary must be built with CGO_ENABLED=0)", errno)
	}
	return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) across all threads: %w", errno)
}
