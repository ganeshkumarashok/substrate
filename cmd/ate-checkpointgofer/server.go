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
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

// Reader settings for checkpoint.img and pages_meta.img when served from a
// local restore_dir. These two files are read by the sentry sequentially
// (wrapped in its own 8 MiB stateio.BufReader on the client side - see
// getRestoreReadersForCheckpointGofer in runsc/boot/controller.go), unlike
// pages.img, which is read with high, page-granularity parallelism as the
// sandbox faults memory in. matching the client's buffer size means each of
// its buffered reads becomes exactly one of ours; a handful of in-flight
// slots is enough since the client only has one buffered read outstanding
// at a time, with a little headroom for pipelining.
const (
	localMiscMaxReadBytes = 8 << 20 // 8 MiB
	localMiscMaxRanges    = 1
	localMiscMaxParallel  = 4
)

// Reader settings for a remote (lazily-fetched) checkpoint file, exactly as
// specified in spec section 4: stateio.NewIOReader(r, 4 MiB, 1024, 16).
const (
	remoteMaxFetchBytes = 4 << 20
	remoteMaxRanges     = 1024
	remoteMaxParallel   = 16
)

// goferServer implements stateipc.AsyncFileServerImpl (OpenRead, OpenWrite,
// Destroy), serving the three gVisor checkpoint files either from
// restore_dir (passthrough mode) or, for files configured as remote, through
// the seam in remote.go.
type goferServer struct {
	cfg    *config
	logger *log.Logger
	cpus   int

	// restoreDirFD is an O_PATH-less, O_DIRECTORY FD opened once at startup
	// and used as the openat2 RESOLVE_BENEATH base for every local file
	// open, so that local opens can never escape restore_dir regardless of
	// what the requested (whitelisted) name turns out to resolve to.
	restoreDirFD int

	ctx    context.Context
	cancel context.CancelFunc

	stats *statsRecorder

	// remoteMu guards remoteFiles: openRemote records each remote file it
	// successfully opens here, and writeStats reads them back at shutdown
	// (after every reader has already been closed - see Destroy) to attach
	// each one's final remoteFileStats. OpenRead calls are not documented as
	// serialized, so this needs its own lock rather than reusing stats.mu.
	remoteMu    sync.Mutex
	remoteFiles map[string]remoteFile
}

// newGoferServer opens restore_dir and returns a goferServer ready to be
// registered with stateipc.NewAsyncFileServer. The caller owns calling
// Destroy (via the urpc server's Stop, which calls it for us - see main.go).
func newGoferServer(cfg *config, logger *log.Logger) (*goferServer, error) {
	dirFD, err := openRestoreDir(cfg.RestoreDir)
	if err != nil {
		return nil, fmt.Errorf("opening restore dir %q: %w", cfg.RestoreDir, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &goferServer{
		cfg:          cfg,
		logger:       logger,
		cpus:         runtime.NumCPU(),
		restoreDirFD: dirFD,
		ctx:          ctx,
		cancel:       cancel,
		stats:        newStatsRecorder(),
		remoteFiles:  make(map[string]remoteFile),
	}, nil
}

// openRestoreDir opens restore_dir itself, applying the same symlink-
// refusing discipline openLocal already applies to every file inside it
// (S5, S7): a compromised worker pod sharing the node's storage can replace
// a file *inside* restore_dir with a symlink (the threat openLocal's
// RESOLVE_NO_SYMLINKS defends against - see its doc comment), but it can
// just as easily replace restore_dir's own directory entry with a symlink
// to another actor's data before the gofer ever starts. Without this check,
// that symlink would be followed silently here, and every subsequent
// RESOLVE_BENEATH open in openLocal would then be innocently sandboxed to
// whatever the attacker's symlink points to instead of the real restore_dir.
//
// Only restore_dir's own leaf path component is constrained this way - not
// every component of the path (e.g. via a path-wide RESOLVE_NO_SYMLINKS from
// AT_FDCWD). restore_dir's parent directories are created by ateworker, not
// by anything a compromised worker pod controls, so refusing symlinks there
// too would risk breaking legitimate deployments where an ancestor directory
// (e.g. /run on some distros) is itself a symlink, for no corresponding
// security benefit.
func openRestoreDir(path string) (int, error) {
	parent := filepath.Dir(path)
	base := filepath.Base(path)

	parentFD, err := unix.Open(parent, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("opening parent directory %q: %w", parent, err)
	}
	defer unix.Close(parentFD)

	how := unix.OpenHow{
		Flags:   unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(parentFD, base, &how)
	if err != nil {
		return -1, mapOpenErr(err)
	}
	return fd, nil
}

// canonicalCheckpointFile reports whether path is one of the three file
// names a gVisor sentry ever asks a checkpoint gofer for (spec section 4:
// "only checkpoint.img, pages_meta.img, pages.img (exact names)").
func canonicalCheckpointFile(path string) bool {
	switch path {
	case checkpointfiles.StateFileName, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName:
		return true
	}
	return false
}

// OpenRead implements stateipc.AsyncFileServerImpl.OpenRead.
func (g *goferServer) OpenRead(path string) (stateio.AsyncReader, error) {
	if !canonicalCheckpointFile(path) {
		g.logger.Printf("OpenRead: refusing unknown path %q", path)
		return nil, fmt.Errorf("ate-checkpointgofer: unknown checkpoint file %q: %w", path, fs.ErrNotExist)
	}
	if lf, ok := g.remoteConfigFor(path); ok {
		return g.openRemote(path, lf)
	}
	return g.openLocal(path)
}

// remoteConfigFor reports whether path should be served remotely, and if so
// its lazyFile config. A file is remote iff the gofer is not in passthrough
// mode and the file has an entry in cfg.Files; today that is only ever
// pages.img (spec section 1: only pages.img is indexed), but nothing here
// assumes that.
func (g *goferServer) remoteConfigFor(path string) (lazyFile, bool) {
	if g.cfg.passthrough() {
		return lazyFile{}, false
	}
	lf, ok := g.cfg.Files[path]
	return lf, ok
}

// openLocal opens path within restore_dir and wraps it in a stateio reader
// appropriate to that file, matching the settings runsc's own local
// (non-gofer) restore path uses (spec section 4).
//
// Security (S5, S7, deviation from path traversal entirely): path is
// already constrained to the three literal names checked by
// canonicalCheckpointFile, none of which contain "/" or "..", so this does
// not by itself need to defend against traversal in path. The
// RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS openat2 flags
// are defense in depth against a restore_dir that a compromised worker pod
// has tampered with (e.g. replacing "pages.img" with a symlink to another
// actor's snapshot elsewhere on the node's shared /var/lib/ate - see design
// doc section 7.2): such a symlink is refused outright (ELOOP) rather than
// silently followed.
func (g *goferServer) openLocal(name string) (stateio.AsyncReader, error) {
	// O_NONBLOCK prevents a planted FIFO from blocking openat2 before Fstat
	// rejects non-regular files; regular files ignore O_NONBLOCK on Linux.
	how := unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(g.restoreDirFD, name, &how)
	if err != nil {
		wrapped := fmt.Errorf("ate-checkpointgofer: open %q in restore dir: %w", name, mapOpenErr(err))
		g.stats.recordOpenErr(name, true, wrapped)
		return nil, wrapped
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		wrapped := fmt.Errorf("ate-checkpointgofer: fstat %q: %w", name, err)
		g.stats.recordOpenErr(name, true, wrapped)
		return nil, wrapped
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		wrapped := fmt.Errorf("ate-checkpointgofer: %q in restore dir is not a regular file", name)
		g.stats.recordOpenErr(name, true, wrapped)
		return nil, wrapped
	}

	g.stats.recordOpen(name, true, st.Size)
	if name == checkpointfiles.PagesFileName {
		return stateio.NewPagesFileFDReaderDefault(int32(fd), g.cpus), nil
	}
	return stateio.NewFDReader(int32(fd), localMiscMaxReadBytes, localMiscMaxRanges, localMiscMaxParallel), nil
}

// mapOpenErr normalizes "not found" errno values from openat2 to
// fs.ErrNotExist, so that callers (and the sentry, on the other end of
// urpc, which only preserves the error string - see controller.go) can
// treat a genuinely missing pages_meta.img the same way the GCS-backed
// upstream gofer's "not exist" case is treated (not a hard failure for that
// one optional file). It is shared by every openat2 call site in this
// package (openLocal, openRestoreDir, writeFileNoFollow), so its messages
// deliberately don't name a specific path's role.
func mapOpenErr(err error) error {
	switch err {
	case unix.ENOENT:
		return fs.ErrNotExist
	case unix.ELOOP:
		// RESOLVE_NO_SYMLINKS/RESOLVE_NO_MAGICLINKS rejected a symlink or
		// magic link at or beneath the requested name.
		return fmt.Errorf("%w (refusing to follow a symlink or magic link)", fs.ErrPermission)
	case unix.EXDEV:
		return fmt.Errorf("%w (escapes the directory it must stay beneath)", fs.ErrPermission)
	default:
		return err
	}
}

// openRemote opens a checkpoint file through the seam in remote.go.
func (g *goferServer) openRemote(name string, lf lazyFile) (stateio.AsyncReader, error) {
	indexSHA256, err := hex.DecodeString(lf.IndexSHA256)
	if err != nil || len(indexSHA256) != 32 {
		// config.go already validated this, so this should be unreachable;
		// fail closed anyway rather than panic on a slice-copy below.
		wrapped := fmt.Errorf("ate-checkpointgofer: internal error: files[%q].index_sha256 is not valid", name)
		g.stats.recordOpenErr(name, false, wrapped)
		return nil, wrapped
	}
	certSHA256, err := hex.DecodeString(g.cfg.CertSHA256)
	if err != nil || len(certSHA256) != 32 {
		wrapped := fmt.Errorf("ate-checkpointgofer: internal error: cert_sha256 is not valid")
		g.stats.recordOpenErr(name, false, wrapped)
		return nil, wrapped
	}
	capability, err := decodeCapability(g.cfg.Capability)
	if err != nil {
		// Do not include err's text: on some inputs it can echo back
		// fragments of the (invalid) encoded capability.
		wrapped := fmt.Errorf("ate-checkpointgofer: internal error: capability is not valid")
		g.stats.recordOpenErr(name, false, wrapped)
		return nil, wrapped
	}

	rcfg := remoteFileConfig{
		Name:        name,
		Socket:      g.cfg.Socket,
		Session:     g.cfg.Session,
		Capability:  capability,
		DataObject:  lf.Data,
		IndexObject: lf.Index,
		IndexSize:   lf.IndexSize,
	}
	copy(rcfg.CertSHA256[:], certSHA256)
	copy(rcfg.IndexSHA256[:], indexSHA256)

	rf, err := newRemoteFile(g.ctx, rcfg)
	if err != nil {
		wrapped := fmt.Errorf("ate-checkpointgofer: open remote file %q: %w", name, err)
		g.stats.recordOpenErr(name, false, wrapped)
		return nil, wrapped
	}
	g.stats.recordOpen(name, false, rf.Size())
	g.remoteMu.Lock()
	g.remoteFiles[name] = rf
	g.remoteMu.Unlock()
	return newRemoteAsyncReader(g.ctx, rf, remoteMaxFetchBytes, remoteMaxRanges, remoteMaxParallel, g.writeStats), nil
}

// remoteAsyncReader implements stateio.AsyncReader directly over a remoteFile
// (instead of gVisor's test-only stateio.IOReader): AddReadv preserves the
// entire multi-iovec vector so vecRemoteFile plans one coalesced range fetch,
// and Close cancels its context before joining workers so in-flight HTTP reads
// abort promptly rather than deadlocking shutdown.
type remoteAsyncReader struct {
	stateio.NoRegisterClientFD

	src          remoteFile
	maxReadBytes uint64
	maxRanges    int
	subs         chan remoteReadSub
	cmps         chan stateio.Completion
	cancel       context.CancelFunc
	workers      sync.WaitGroup
	closeOnce    sync.Once
	closeErr     error
	onClose      func()
}

type remoteReadSub struct {
	id  int
	off int64
	dst stateio.LocalClientRanges
}

func newRemoteAsyncReader(parent context.Context, src remoteFile, maxReadBytes uint64, maxRanges, maxParallel int, onClose func()) *remoteAsyncReader {
	ctx, cancel := context.WithCancel(parent)
	r := &remoteAsyncReader{
		src:          src,
		maxReadBytes: maxReadBytes,
		maxRanges:    maxRanges,
		subs:         make(chan remoteReadSub, maxParallel),
		cmps:         make(chan stateio.Completion, maxParallel),
		cancel:       cancel,
		onClose:      onClose,
	}
	r.workers.Add(maxParallel)
	for range maxParallel {
		go r.workerMain(ctx)
	}
	return r
}

func (r *remoteAsyncReader) Close() error {
	r.closeOnce.Do(func() {
		r.cancel()
		r.workers.Wait()
		r.closeErr = r.src.Close()
		if r.onClose != nil {
			// Publish final stats as soon as pages.img closes, before gVisor's
			// AsyncPagesFileLoad signals restoreDone to `runsc wait -restore`.
			r.onClose()
		}
	})
	return r.closeErr
}

func (r *remoteAsyncReader) MaxReadBytes() uint64 { return r.maxReadBytes }
func (r *remoteAsyncReader) MaxRanges() int       { return r.maxRanges }
func (r *remoteAsyncReader) MaxParallel() int     { return cap(r.subs) }

func (r *remoteAsyncReader) AddRead(id int, off int64, _ stateio.DestinationFile, _ memmap.FileRange, dstMap []byte) {
	r.subs <- remoteReadSub{
		id:  id,
		off: off,
		dst: stateio.LocalClientMapping(dstMap),
	}
}

func (r *remoteAsyncReader) AddReadv(id int, off int64, _ uint64, _ stateio.DestinationFile, _ []memmap.FileRange, dstMaps []unix.Iovec) {
	r.subs <- remoteReadSub{
		id:  id,
		off: off,
		dst: stateio.LocalClientMappings(dstMaps),
	}
}

func (r *remoteAsyncReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	return stateio.CompletionChanWait(r.cmps, cs, minCompletions)
}

func (r *remoteAsyncReader) workerMain(ctx context.Context) {
	defer r.workers.Done()
	vr, isVec := r.src.(vecRemoteFile)
	for {
		select {
		case <-ctx.Done():
			return
		case sub := <-r.subs:
			var done uint64
			var doneErr error
			if isVec {
				bufs := make([][]byte, 0, 8)
				for _, m := range sub.dst.Mappings {
					bufs = append(bufs, m)
				}
				n, err := vr.ReadAtVec(ctx, sub.off, bufs)
				done = uint64(n)
				doneErr = err
			} else {
				off := sub.off
				for _, dst := range sub.dst.Mappings {
					n, err := r.src.ReadAt(dst, off)
					off += int64(n)
					done += uint64(n)
					if err != nil {
						doneErr = err
						break
					}
				}
			}
			r.cmps <- stateio.Completion{
				ID:  sub.id,
				N:   done,
				Err: doneErr,
			}
		}
	}
}

// OpenWrite implements stateipc.AsyncFileServerImpl.OpenWrite. S5:
// ate-checkpointgofer never serves writes; it holds no storage credentials
// and the design explicitly keeps checkpoint writes on the authenticated
// bulk path (atelet's existing UploadSnapshot), not through a sidecar that
// runs for the lifetime of a restored, running actor.
func (g *goferServer) OpenWrite(path string) (stateio.AsyncWriter, error) {
	g.logger.Printf("OpenWrite: refusing write request for %q", path)
	return nil, fmt.Errorf("ate-checkpointgofer: writes are not supported (%q): %w", path, fs.ErrPermission)
}

// Destroy implements stateipc.AsyncFileServerImpl.Destroy. It is called by
// the urpc server's Stop (see main.go) after every open file has already
// been closed (each file's own Close, triggered by the stateipc server
// shutting down its ioEndpoints, has already run - for a remote file, that
// in turn closes the remoteFile returned by newRemoteFile, which is
// responsible for the plugin session's DELETE per spec section 4).
func (g *goferServer) Destroy() {
	g.cancel()
	if g.restoreDirFD >= 0 {
		if err := unix.Close(g.restoreDirFD); err != nil {
			g.logger.Printf("Destroy: closing restore dir fd: %v", err)
		}
		g.restoreDirFD = -1
	}
	g.writeStats()
}

func (g *goferServer) writeStats() {
	if g.cfg.StatsPath == "" {
		return
	}
	// Every remote file's reader (and, for the last one, the shared
	// session) has already been closed by this point (see Destroy's doc
	// comment above), but closing never clears a *lazysnapshot.ReaderAt's
	// counters, so its Stats() is still exactly the final tally.
	g.remoteMu.Lock()
	for name, rf := range g.remoteFiles {
		if sp, ok := rf.(remoteFileStatsProvider); ok {
			g.stats.attachRemoteStats(name, sp.Stats())
		}
	}
	g.remoteMu.Unlock()
	snap := g.stats.snapshot(g.cfg.passthrough())
	b, err := snap.marshal()
	if err != nil {
		g.logger.Printf("Destroy: marshaling stats: %v", err)
		return
	}
	if err := writeFileNoFollow(g.cfg.StatsPath, b, 0o600); err != nil {
		g.logger.Printf("Destroy: writing stats to %q: %v", g.cfg.StatsPath, err)
	}
}

// writeFileNoFollow atomically writes data to path with mode perm, refusing to
// follow a symlink (or magic link) at path's final component. It verifies path
// itself is not a symlink first, writes a sibling temporary file with
// RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS, checks Close(), and renames it
// into place so readers never observe a partial/truncated stats file.
func writeFileNoFollow(path string, data []byte, perm uint32) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirFD, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %q: %w", dir, err)
	}
	defer unix.Close(dirFD)

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("opening %q: %w (refusing to follow a symlink)", path, fs.ErrPermission)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("opening %q: %w (not a regular file)", path, fs.ErrPermission)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("stating %q: %w", path, mapOpenErr(err))
	}

	tmpBase := "." + base + ".tmp"
	how := unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC | unix.O_CLOEXEC,
		Mode:    uint64(perm),
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(dirFD, tmpBase, &how)
	if err != nil {
		return fmt.Errorf("opening temp %q: %w", tmpBase, mapOpenErr(err))
	}
	writeFailed := true
	defer func() {
		if writeFailed {
			_ = unix.Unlinkat(dirFD, tmpBase, 0)
		}
	}()

	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("writing %q: %w", path, err)
		}
		data = data[n:]
	}
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("closing %q: %w", path, err)
	}
	if err := unix.Renameat(dirFD, tmpBase, dirFD, base); err != nil {
		return fmt.Errorf("renaming %q: %w", path, err)
	}
	writeFailed = false
	return nil
}
