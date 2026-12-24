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

// Lazy restore (spec section 5): ateworker-gvisor's side of wiring a
// RestoreWorkloadRequest.lazy_restore into the runsc sidecar gVisor forks to
// serve pages.img over the plugin's read session instead of reading it from
// actor_dirs.restore_dir. Everything in this file runs before runsc is ever
// invoked (prepareLazyRestore) or after its "restore" command has returned
// (removeMarker, cleanup, readStats); runsc.go's restoreEnv/restoreCommand
// is the only place the setup this file builds is actually handed to runsc.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"go.ate.dev/substrate/internal/proto/ateworkerpb"
)

const (
	// defaultLazyRunDir is where ateworker-gvisor builds the pod-private
	// per-actor directory for a lazy restore. AteWorkerService.lazyRunDir
	// defaults to this; it is a field, not only a constant, so tests can
	// point it at a fixture tree instead (the same reason cgroupRoot is a
	// field - see hosted.go/ckptcgroup.go).
	defaultLazyRunDir = "/run/ate-lazy"

	// gcsOptsFileName is the marker file gVisor's runsc looks for, in the
	// restore directory, to decide whether to fork a checkpoint gofer
	// (gvisor.dev/gvisor/runsc/sandbox/sandbox.go:
	// checkpointGCSOptsFileName, hasGCSOpts,
	// maybeStartCheckpointGoferAndGetSocket). Only its presence matters for
	// that decision (spec section 5: "content ignored, marker only").
	//
	// hasGCSOpts/isGCSRestorePath check each image path independently, by
	// that path's own directory: a filesystem checkpoint's
	// --fs-restore-image-path <restore_dir>/fs looks for
	// <restore_dir>/fs/gcs_opts.json, never <restore_dir>/gcs_opts.json.
	// writeLazyRestoreMarker only ever writes the marker at restoreDir's own
	// top level (actor_dirs.restore_dir, used for the sandbox's own
	// -image-path) and never inside "fs" or "rootfs" - so a VOLUMES/ROOTFS
	// restore's filesystem-checkpoint restore (which never sets
	// lazy_restore to begin with - see RestoreWorkload's fidelity check)
	// cannot be made to start a checkpoint gofer it was never asked for by
	// this marker, and conversely a MEMORY restore's own filesystem
	// checkpoint restore (every fidelity also restores the durable-dir "fs"
	// bundle - see fscheckpoint.go) does not pick it up either.
	gcsOptsFileName = "gcs_opts.json"

	// sidecarsDirName is the subdirectory of the per-actor lazy-restore
	// directory that GVISOR_SIDECAR_BINARIES_DIR is set to.
	sidecarsDirName = "sidecars"

	// checkpointGoferSidecarName is the sidecar binary file name runsc
	// resolves for the checkpoint gofer: gvisorbinaries.CheckpointGofer.Name
	// ("checkpointgofer") in gvisor.dev/gvisor/runsc/gvisorbinaries -
	// Binary.Path() joins this name onto the sidecar directory verbatim.
	// This is the file name runsc looks up, not argv[0]
	// ("runsc-checkpointgofer", which sandbox.go hardcodes when it execs
	// whatever this name resolves to); a symlink's name is what matters
	// here, not what the process calls itself once running.
	checkpointGoferSidecarName = "checkpointgofer"

	// gvisorBinDirName is the directory of sidecar binaries runsc looks for
	// next to its own binary when GVISOR_SIDECAR_BINARIES_DIR is unset
	// (gvisorbinaries.go: binDirName).
	gvisorBinDirName = "gvisor-bin"

	// gvisorSidecarBinariesDirEnv and ateLazyRestoreEnv are the two
	// environment variables ateworker-gvisor sets, and only for the "runsc
	// restore" command (runsc.go: runsc.restoreEnv, consulted solely by
	// restoreCommand). Never logged, never written to disk (S1, S8).
	gvisorSidecarBinariesDirEnv = "GVISOR_SIDECAR_BINARIES_DIR"
	ateLazyRestoreEnv           = "ATE_LAZY_RESTORE"

	// maxGoferStatsBytes bounds how much of the gofer's stats_path this
	// process reads back, so a corrupted or hostile file can't make
	// ateworker-gvisor allocate unbounded memory - defense in depth, not a
	// trust boundary this process actually relies on (the gofer that wrote
	// it runs in the same sandbox cgroup as the rest of this actor's
	// workload). Matches ate-checkpointgofer's own maxConfigBytes
	// discipline for ATE_LAZY_RESTORE in spirit.
	maxGoferStatsBytes = 64 << 10
)

// ateLazyRestoreFile and ateLazyRestoreConfig mirror
// cmd/ate-checkpointgofer's lazyFile and config types (config.go) field for
// field. The two packages cannot share a Go type: ate-checkpointgofer is its
// own nested Go module, pinned to an exact gvisor.dev/gvisor version
// specifically so the main module never depends on it (see that package's
// README, "Why a nested Go module"), so this is kept in sync by hand.
// parseConfig there decodes with json.Decoder.DisallowUnknownFields and
// requires every field this config sets (outside passthrough mode, which
// production restores never use), so any drift here - an extra field, a
// renamed one, or a missing required one - would make a lazy restore fail
// closed inside the gofer with a parse error. TestBuildLazyRestoreEnv
// round-trips a built value through a local copy of parseConfig's shape to
// guard against silent drift.
type ateLazyRestoreFile struct {
	Data        string `json:"data"`
	Index       string `json:"index"`
	IndexSHA256 string `json:"index_sha256"`
}

// ateLazyRestoreConfig is ATE_LAZY_RESTORE's JSON shape. See
// ateLazyRestoreFile's doc comment.
type ateLazyRestoreConfig struct {
	V          int                           `json:"v"`
	RestoreDir string                        `json:"restore_dir"`
	Socket     string                        `json:"socket,omitempty"`
	CertSHA256 string                        `json:"cert_sha256,omitempty"`
	Session    string                        `json:"session,omitempty"`
	Capability string                        `json:"capability,omitempty"`
	Files      map[string]ateLazyRestoreFile `json:"files,omitempty"`
	StatsPath  string                        `json:"stats_path,omitempty"`
}

// lazyRestoreSetup is the per-restore state a lazy restore builds before
// runsc is ever invoked, and tears down afterward.
type lazyRestoreSetup struct {
	// dir is lazyRunDir/actorUID: the whole pod-private directory this
	// restore owns, removed in full by cleanup.
	dir string
	// statsPath is where the gofer writes its stats JSON on shutdown
	// (dir/stats.json).
	statsPath string
	// markerPath is <restoreDir>/gcs_opts.json, removed by removeMarker
	// independently of (and generally well before) cleanup.
	markerPath string
	// restoreEnv is the exact (and only) extra environment runsc's "restore"
	// command gets for this request (runsc.go: runsc.restoreEnv).
	restoreEnv []string
}

// verifyCheckpointGoferBinary fails closed (S7) unless path names a usable,
// executable regular file. Called before ateworker-gvisor does anything else
// for a lazy restore - in particular, before it ever invokes runsc - so a
// misconfigured --checkpoint-gofer-path produces a clear error here rather
// than a cryptic failure deep inside a sidecar fork.
func verifyCheckpointGoferBinary(path string) error {
	if path == "" {
		return errors.New("lazy restore requires --checkpoint-gofer-path, which is unset")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("checkpoint gofer binary %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("checkpoint gofer binary %q is not a regular file", path)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("checkpoint gofer binary %q is not executable", path)
	}
	return nil
}

// gvisorBinDir resolves the real sidecar-binaries directory for the runsc
// binary at runscPath, mirroring
// gvisor.dev/gvisor/runsc/gvisorbinaries.DirForExecutable exactly, minus its
// GVISOR_SIDECAR_BINARIES_DIR override (consulting that env var here would
// be circular: setting it to our own directory is the whole point). Used so
// that every sidecar runsc would otherwise have resolved next to its own
// binary gets a symlink in our directory too (see buildSidecarsDir).
func gvisorBinDir(runscPath string) (string, error) {
	dir := filepath.Join(filepath.Dir(runscPath), gvisorBinDirName)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return dir, nil
	}
	resolved, err := filepath.EvalSymlinks(runscPath)
	if err != nil {
		return "", fmt.Errorf("cannot resolve path to runsc binary %q: %w", runscPath, err)
	}
	return filepath.Join(filepath.Dir(resolved), gvisorBinDirName), nil
}

// ensureLazyRestoreDir creates a pod-private, execution-unique directory under
// lazyRunDir/actorUID (0700). Keying by executionUID (or a unique temp subdir
// when executionUID is empty) prevents a delayed cleanup goroutine from an
// earlier activation of the same actor from deleting a replacement
// activation's sidecar directory or stats. Symlinks at lazyRunDir, actorDir,
// or the execution directory are refused (S7).
func ensureLazyRestoreDir(lazyRunDir, actorUID, executionUID string) (string, error) {
	if err := os.MkdirAll(lazyRunDir, 0o700); err != nil {
		return "", fmt.Errorf("while creating %q: %w", lazyRunDir, err)
	}
	if fi, err := os.Lstat(lazyRunDir); err != nil {
		return "", fmt.Errorf("while checking %q: %w", lazyRunDir, err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to use %q: it is a symlink", lazyRunDir)
	}

	actorDir := filepath.Join(lazyRunDir, actorUID)
	fi, err := os.Lstat(actorDir)
	switch {
	case err == nil && fi.Mode()&os.ModeSymlink != 0:
		return "", fmt.Errorf("refusing to reuse %q: it is a symlink", actorDir)
	case err == nil && !fi.IsDir():
		return "", fmt.Errorf("refusing to reuse %q: it is not a directory", actorDir)
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(actorDir, 0o700); err != nil {
			return "", fmt.Errorf("while creating %q: %w", actorDir, err)
		}
	case err != nil:
		return "", fmt.Errorf("while checking %q: %w", actorDir, err)
	}

	if executionUID == "" {
		dir, err := os.MkdirTemp(actorDir, "exec-*")
		if err != nil {
			return "", fmt.Errorf("while creating execution dir under %q: %w", actorDir, err)
		}
		return dir, nil
	}
	if executionUID != filepath.Base(executionUID) || executionUID == "." || executionUID == ".." {
		return "", fmt.Errorf("invalid execution UID %q", executionUID)
	}
	dir := filepath.Join(actorDir, executionUID)
	fi, err = os.Lstat(dir)
	switch {
	case err == nil && fi.Mode()&os.ModeSymlink != 0:
		return "", fmt.Errorf("refusing to reuse %q: it is a symlink", dir)
	case err == nil && !fi.IsDir():
		return "", fmt.Errorf("refusing to reuse %q: it is not a directory", dir)
	case err == nil:
		if err := os.RemoveAll(dir); err != nil {
			return "", fmt.Errorf("while removing stale %q: %w", dir, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("while checking %q: %w", dir, err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("while creating %q: %w", dir, err)
	}
	return dir, nil
}

// buildSidecarsDir creates dir/sidecars (0700) with one symlink per entry in
// the real gvisor-bin directory, so that pointing
// GVISOR_SIDECAR_BINARIES_DIR at it instead never hides a sidecar runsc
// would otherwise have found next to its own binary (spec section 5: "the
// env var overrides the directory for ALL sidecars, including gvisor_sentry,
// so every one must be present") - except "checkpointgofer", which always
// points at goferPath instead, regardless of whether the real directory has
// an entry by that name (ate-checkpointgofer fully replaces it).
func buildSidecarsDir(dir, realBinDir, goferPath string) (string, error) {
	sidecarsDir := filepath.Join(dir, sidecarsDirName)
	if err := os.Mkdir(sidecarsDir, 0o700); err != nil {
		return "", fmt.Errorf("while creating %q: %w", sidecarsDir, err)
	}

	entries, err := os.ReadDir(realBinDir)
	if err != nil {
		return "", fmt.Errorf("while listing %q: %w", realBinDir, err)
	}
	for _, entry := range entries {
		if entry.Name() == checkpointGoferSidecarName {
			continue // overridden below, regardless of whether it exists here
		}
		target := filepath.Join(realBinDir, entry.Name())
		if err := os.Symlink(target, filepath.Join(sidecarsDir, entry.Name())); err != nil {
			return "", fmt.Errorf("while linking sidecar %q: %w", entry.Name(), err)
		}
	}
	if err := os.Symlink(goferPath, filepath.Join(sidecarsDir, checkpointGoferSidecarName)); err != nil {
		return "", fmt.Errorf("while linking the checkpoint gofer sidecar: %w", err)
	}
	return sidecarsDir, nil
}

// writeLazyRestoreMarker creates restoreDir/gcs_opts.json (0600): see
// gcsOptsFileName's doc comment for what reads it and why its location is
// safe. O_EXCL|O_NOFOLLOW together mean the open fails outright (S7),
// rather than silently writing through it, if restoreDir already somehow
// contains an entry by this name - in particular a symlink, planted or left
// over.
func writeLazyRestoreMarker(path string) error {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("while creating %q: %w", path, err)
	}
	// Content is never read for runsc's "should I fork a gofer" check -
	// only presence matters - but a different, GCS-native use of this same
	// marker file (getGCSURIFromImagePath) does best-effort parse it as
	// {"bucket":...}; write a valid empty JSON object rather than zero
	// bytes so that parse simply finds no bucket field, instead of logging
	// a decode warning for no reason.
	writeErr := writeAll(fd, []byte("{}\n"))
	closeErr := unix.Close(fd)
	if err := errors.Join(writeErr, closeErr); err != nil {
		// Roll back the marker we just created so a failed write cannot leave
		// an orphan gcs_opts.json behind.
		_ = os.Remove(path)
		return fmt.Errorf("while writing %q: %w", path, err)
	}
	return nil
}

// writeAll writes the whole of b to fd, looping over short writes.
func writeAll(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := unix.Write(fd, b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// buildLazyRestoreEnv renders the two environment variables ateworker-gvisor
// sets for the "runsc restore" command of a lazy restore. Neither this
// function nor any caller ever logs its return value (S1, S8).
func buildLazyRestoreEnv(sidecarsDir, restoreDir, statsPath string, lazy *ateworkerpb.LazyRestore) ([]string, error) {
	files := make(map[string]ateLazyRestoreFile, len(lazy.GetFiles()))
	for name, lf := range lazy.GetFiles() {
		files[name] = ateLazyRestoreFile{
			Data:        lf.GetDataObject(),
			Index:       lf.GetIndexObject(),
			IndexSHA256: lf.GetIndexSha256(),
		}
	}
	cfg := ateLazyRestoreConfig{
		V:          1,
		RestoreDir: restoreDir,
		Socket:     lazy.GetSocketPath(),
		CertSHA256: hex.EncodeToString(lazy.GetServerCertSha256()),
		Session:    lazy.GetSessionId(),
		Capability: base64.RawURLEncoding.EncodeToString(lazy.GetCapability()),
		Files:      files,
		StatsPath:  statsPath,
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		// Unreachable in practice (every field is a string or a map of
		// strings), but never format cfg into the error regardless: it
		// carries the capability.
		return nil, errors.New("while marshaling the lazy restore config")
	}
	return []string{
		gvisorSidecarBinariesDirEnv + "=" + sidecarsDir,
		ateLazyRestoreEnv + "=" + string(b),
	}, nil
}

// prepareLazyRestore does every lazy-restore setup step that must happen
// before runsc is invoked (spec section 5): verifying the gofer binary,
// building the pod-private sidecar directory, and writing the gcs_opts.json
// marker. It never touches runsc itself, and cleans up fully on its own
// failure. A caller for whom a later step fails (after this returns
// successfully) must still call removeMarker and cleanup - see
// RestoreWorkload.
func prepareLazyRestore(lazyRunDir, goferPath, actorUID, executionUID, runscPath, restoreDir string, lazy *ateworkerpb.LazyRestore) (*lazyRestoreSetup, error) {
	if err := verifyCheckpointGoferBinary(goferPath); err != nil {
		return nil, err
	}
	absGoferPath, err := filepath.Abs(goferPath)
	if err != nil {
		return nil, fmt.Errorf("while resolving checkpoint gofer path %q: %w", goferPath, err)
	}

	realBinDir, err := gvisorBinDir(runscPath)
	if err != nil {
		return nil, err
	}

	dir, err := ensureLazyRestoreDir(lazyRunDir, actorUID, executionUID)
	if err != nil {
		return nil, err
	}
	setup := &lazyRestoreSetup{
		dir:        dir,
		statsPath:  filepath.Join(dir, "stats.json"),
		markerPath: filepath.Join(restoreDir, gcsOptsFileName),
	}

	sidecarsDir, err := buildSidecarsDir(dir, realBinDir, absGoferPath)
	if err != nil {
		_ = setup.cleanup()
		return nil, err
	}

	if err := writeLazyRestoreMarker(setup.markerPath); err != nil {
		_ = setup.cleanup()
		return nil, err
	}

	env, err := buildLazyRestoreEnv(sidecarsDir, restoreDir, setup.statsPath, lazy)
	if err != nil {
		_ = setup.removeMarker()
		_ = setup.cleanup()
		return nil, err
	}
	setup.restoreEnv = env
	return setup, nil
}

// removeMarker removes restoreDir's gcs_opts.json, as soon as the sandbox's
// `runsc restore` has returned. Idempotent.
func (l *lazyRestoreSetup) removeMarker() error {
	if err := os.Remove(l.markerPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// cleanup removes this activation's execution-unique lazy-restore directory
// (sidecars/ and stats.json), then best-effort rmdirs the actor parent only if
// empty so a concurrent sibling activation is never disturbed. Idempotent.
func (l *lazyRestoreSetup) cleanup() error {
	if err := os.RemoveAll(l.dir); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(l.dir))
	return nil
}

// readStats reads back the gofer's stats_path, written by its Destroy once
// background page loading finishes and the urpc server shuts down its
// ioEndpoints, for ateworker-gvisor to log. It never contains file contents,
// digests, or the capability (ate-checkpointgofer's own stats.go doc
// comment, S8).
//
// O_NOFOLLOW and a size cap (maxGoferStatsBytes) are defense in depth here,
// not a trust boundary this process relies on: the gofer that wrote this
// file runs in the same sandbox cgroup as the rest of this actor's workload.
// Absent, oversized, or malformed is reported as ok=false, never an error:
// this is operational visibility, and its absence never fails or blocks a
// restore that has, by the time this is called, already completed.
func (l *lazyRestoreSetup) readStats() (json.RawMessage, bool) {
	fd, err := unix.Open(l.statsPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 || st.Size > maxGoferStatsBytes {
		return nil, false
	}
	buf := make([]byte, st.Size)
	for off := 0; off < len(buf); {
		n, err := unix.Read(fd, buf[off:])
		if err != nil || n == 0 {
			return nil, false
		}
		off += n
	}
	if !json.Valid(buf) {
		return nil, false
	}
	return json.RawMessage(buf), true
}
