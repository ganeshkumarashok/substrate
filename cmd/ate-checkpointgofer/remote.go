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

// This file implements remote mode: a remoteFile backed by
// pkg/lazysnapshot.ReaderAt, fetching an indexed checkpoint file's bytes from
// the object-store plugin's read server on demand rather than reading it
// from restore_dir. It has no gVisor or OS-specific dependency (same as the
// seam it replaces), so it (and remote_test.go) build and test on every
// platform; the plugin and sentry wire protocols it participates in are both
// exercised for real only under e2e_test.go and the Docker-based test run
// (see README.md).
package main

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// remoteFile is the minimal surface server.go needs from a remote-backed
// checkpoint file. It is implemented by httpRemoteFile below (the
// production implementation, wrapping pkg/lazysnapshot.ReaderAt) and by
// fakeRemoteFile in remote_test.go / server_test.go (for tests that don't
// need a real plugin).
type remoteFile interface {
	io.ReaderAt
	// Size returns the file's logical size in bytes, for stats and for
	// stateio.NewIOReader's callers (today, informational only: stateio
	// itself doesn't need the size up front).
	Size() int64
	// Close releases any resources (e.g. the plugin read session) held by
	// this remoteFile. It is called automatically by the stateio.AsyncReader
	// that wraps it (see openRemote in server.go), since stateio.IOReader's
	// Close method closes its source if it implements io.Closer.
	Close() error
}

// remoteFileConfig carries everything a remoteFile constructor needs,
// gathered once from the parsed config (config.go) plus the specific
// lazyFile entry for the requested name, so that newRemoteFile does not need
// its own copy of config-parsing or validation logic.
type remoteFileConfig struct {
	// Name is the checkpoint file name being opened remotely (e.g.
	// "pages.img").
	Name string
	// Socket, CertSHA256, Session, Capability are the plugin read-session
	// fields from config (spec section 3.1-3.3). CertSHA256 and Capability
	// are already decoded to raw bytes here so that remote.go never needs to
	// re-parse hex/base64, and so that nothing downstream of config.go's
	// validation ever formats the raw capability string into a log or error
	// (S1, S8).
	Socket      string
	CertSHA256  [32]byte
	Session     string
	Capability  []byte
	DataObject  string
	IndexObject string
	IndexSHA256 [32]byte
}

// sessionFetcher is the seam between remote.go and pkg/lazysnapshot's wire
// client: lazysnapshot.RangeFetcher (what a *lazysnapshot.ReaderAt fetches
// frames through) plus the Close a session needs to send its DELETE.
// *lazysnapshot.HTTPFetcher satisfies this directly; newHTTPFetcherTest
// substitutes a fake for unit tests that want to exercise this file's own
// index-fetching and session-sharing logic without a real socket.
type sessionFetcher interface {
	lazysnapshot.RangeFetcher
	Close() error
}

// newHTTPFetcher constructs the real session fetcher. It is a package-level
// var, like newRemoteFile, purely so tests can substitute a fake
// sessionFetcher and exercise acquireSession/fetchAndParseIndex/newRemoteFile
// without dialing a real Unix socket.
var newHTTPFetcher = func(socket string, certSHA256 []byte, session string, capability []byte) sessionFetcher {
	return lazysnapshot.NewHTTPFetcher(socket, certSHA256, session, capability)
}

// sessionKey identifies the one plugin read session a gofer process ever
// opens: ATE_LAZY_RESTORE carries exactly one socket/cert/session/capability
// tuple (config.go), scoped to a single OpenReadSession call, regardless of
// how many of the configured files turn out to be remote.
type sessionKey struct {
	socket     string
	certSHA256 [32]byte
	session    string
	capability string
}

func keyFor(cfg remoteFileConfig) sessionKey {
	return sessionKey{socket: cfg.Socket, certSHA256: cfg.CertSHA256, session: cfg.Session, capability: string(cfg.Capability)}
}

// remoteSession is the shared, refcounted fetcher every remoteFile the
// process opens uses: one real session (one HTTPFetcher, one plugin-side
// capability) multiplexed across every remote checkpoint file, so that
// closing the first file's remoteFile does not tear down the session a
// second remote file (today, never more than pages.img - see
// remoteConfigFor in server.go - but nothing here assumes that) still needs.
type remoteSession struct {
	key     sessionKey
	fetcher sessionFetcher

	refMu sync.Mutex
	refs  int
}

var (
	sharedSessionMu sync.Mutex
	sharedSession   *remoteSession
)

// acquireSession returns the process-wide shared session for cfg, creating
// it (via newHTTPFetcher) on first use and incrementing its refcount
// otherwise. Every release must be paired with exactly one acquireSession
// call that returned it successfully.
func acquireSession(cfg remoteFileConfig) (*remoteSession, error) {
	key := keyFor(cfg)
	sharedSessionMu.Lock()
	defer sharedSessionMu.Unlock()
	if sharedSession != nil {
		if sharedSession.key != key {
			return nil, fmt.Errorf("ate-checkpointgofer: internal error: a second, different remote session was requested in one process (%q)", cfg.Name)
		}
		sharedSession.refs++
		return sharedSession, nil
	}
	s := &remoteSession{
		key:     key,
		fetcher: newHTTPFetcher(cfg.Socket, cfg.CertSHA256[:], cfg.Session, cfg.Capability),
		refs:    1,
	}
	sharedSession = s
	return s, nil
}

// release drops one reference to s, closing its fetcher (sending the plugin
// session's DELETE, spec section 4) exactly once, when the last reference is
// released.
func (s *remoteSession) release() error {
	sharedSessionMu.Lock()
	s.refs--
	last := s.refs == 0
	if last {
		sharedSession = nil
	}
	sharedSessionMu.Unlock()
	if !last {
		return nil
	}
	return s.fetcher.Close()
}

// fetchAndParseIndex fetches cfg.IndexObject through f and parses it against
// cfg.IndexSHA256. The index object's exact size is not in config (spec
// section 4), so this fetches its fixed-size header first, computes the
// object's full length from it (lazysnapshot.IndexLength), and fetches
// exactly the remainder in a second range read - never guessing a size or
// growing a read speculatively, and never trusting header for anything but
// that length (ParseIndex's digest check still covers every byte once
// fetched).
func fetchAndParseIndex(ctx context.Context, f lazysnapshot.RangeFetcher, cfg remoteFileConfig) (*lazysnapshot.Index, error) {
	header := make([]byte, lazysnapshot.HeaderBytes)
	if err := f.FetchRange(ctx, cfg.IndexObject, 0, header); err != nil {
		return nil, fmt.Errorf("fetching index header: %w", err)
	}
	total, err := lazysnapshot.IndexLength(header)
	if err != nil {
		return nil, fmt.Errorf("computing index length: %w", err)
	}
	buf := make([]byte, total)
	copy(buf, header)
	if total > int64(len(header)) {
		if err := f.FetchRange(ctx, cfg.IndexObject, int64(len(header)), buf[len(header):]); err != nil {
			return nil, fmt.Errorf("fetching index remainder: %w", err)
		}
	}
	idx, err := lazysnapshot.ParseIndex(buf, cfg.IndexSHA256)
	if err != nil {
		return nil, fmt.Errorf("parsing index: %w", err)
	}
	return idx, nil
}

// remoteFileStats is the lazy-restore-specific portion of fileStats
// (stats.go) for a remote checkpoint file: pkg/lazysnapshot.Stats' own
// counters, plus the timings spec section 4 asks for that ReaderAt does not
// track itself (first read, last byte served, and bytes actually handed
// back to the sentry, as opposed to FetchedBytes - compressed bytes pulled
// over the wire, which can differ once caching and frame coalescing are
// accounted for).
type remoteFileStats struct {
	Fetches        int64     `json:"fetches"`
	FetchedBytes   int64     `json:"fetched_bytes"`
	FramesDecoded  int64     `json:"frames_decoded"`
	CacheHits      int64     `json:"cache_hits"`
	DigestFailures int64     `json:"digest_failures"`
	BytesServed    int64     `json:"bytes_served"`
	FirstFetch     time.Time `json:"first_fetch,omitempty"`
	FirstReadAt    time.Time `json:"first_read_at,omitempty"`
	LastByteAt     time.Time `json:"last_byte_at,omitempty"`
}

// remoteFileStatsProvider is implemented by httpRemoteFile. It is kept
// separate from the base remoteFile interface (rather than adding Stats to
// it) so that fakeRemoteFile (remote_test.go, server_test.go) and any other
// non-lazysnapshot remoteFile never needs a Stats method: server.go queries
// for it with a type assertion (see openRemote and writeStats).
type remoteFileStatsProvider interface {
	Stats() remoteFileStats
}

// httpRemoteFile is the production remoteFile: an io.ReaderAt over one
// indexed checkpoint file, backed by a *lazysnapshot.ReaderAt reading
// through this process's single shared remoteSession.
type httpRemoteFile struct {
	session *remoteSession
	reader  *lazysnapshot.ReaderAt
	size    int64

	firstReadOnce sync.Once
	firstReadNano atomic.Int64
	lastByteNano  atomic.Int64
	bytesServed   atomic.Int64

	closeOnce sync.Once
	closeErr  error
}

// ReadAt implements io.ReaderAt, delegating to the wrapped ReaderAt and
// recording the timings and byte count writeStats reports.
func (f *httpRemoteFile) ReadAt(p []byte, off int64) (int, error) {
	f.firstReadOnce.Do(func() { f.firstReadNano.Store(time.Now().UnixNano()) })
	n, err := f.reader.ReadAt(p, off)
	if n > 0 {
		f.bytesServed.Add(int64(n))
		f.recordLastByte(time.Now())
	}
	return n, err
}

// recordLastByte advances f's "last byte served" timestamp to t, but never
// backwards: concurrent ReadAt calls can complete out of the order they
// started in, and this must always end up holding the latest completion,
// not whichever one happened to write last.
func (f *httpRemoteFile) recordLastByte(t time.Time) {
	nano := t.UnixNano()
	for {
		old := f.lastByteNano.Load()
		if nano <= old {
			return
		}
		if f.lastByteNano.CompareAndSwap(old, nano) {
			return
		}
	}
}

// Size implements remoteFile.
func (f *httpRemoteFile) Size() int64 { return f.size }

// Close implements remoteFile: it closes the wrapped ReaderAt and releases
// this process's one shared session (sending the plugin session's DELETE
// exactly once, when the last remoteFile using it closes - see
// remoteSession.release). It is idempotent: the stateio.AsyncReader that
// wraps this (stateio.NewIOReader, in openRemote) closes its source once,
// but Close being safe to call more than once costs nothing and matches
// io.Closer's usual contract.
func (f *httpRemoteFile) Close() error {
	f.closeOnce.Do(func() {
		err := f.reader.Close()
		if sessErr := f.session.release(); sessErr != nil && err == nil {
			err = sessErr
		}
		f.closeErr = err
	})
	return f.closeErr
}

// Stats implements remoteFileStatsProvider.
func (f *httpRemoteFile) Stats() remoteFileStats {
	rs := f.reader.Stats()
	st := remoteFileStats{
		Fetches:        rs.Fetches,
		FetchedBytes:   rs.FetchedBytes,
		FramesDecoded:  rs.FramesDecoded,
		CacheHits:      rs.CacheHits,
		DigestFailures: rs.DigestFailures,
		BytesServed:    f.bytesServed.Load(),
		FirstFetch:     rs.FirstFetch,
	}
	if ns := f.firstReadNano.Load(); ns != 0 {
		st.FirstReadAt = time.Unix(0, ns)
	}
	if ns := f.lastByteNano.Load(); ns != 0 {
		st.LastByteAt = time.Unix(0, ns)
	}
	return st
}

var _ remoteFile = (*httpRemoteFile)(nil)
var _ remoteFileStatsProvider = (*httpRemoteFile)(nil)

// newRemoteFile is the production implementation of the seam described in
// this file's (and remoteFileConfig's) doc comments: it acquires this
// process's one shared plugin read session, fetches and verifies cfg's
// index object against cfg.IndexSHA256, and returns a ReaderAt over
// cfg.DataObject through that same session.
//
// It always fails closed (S7): any error below - a bad socket, a refused
// TLS handshake, an index that fails its digest check - is returned as an
// error and never as a remoteFile that would silently serve zeros or hang.
// No error path here ever includes cfg.Capability's bytes (S1, S8); the
// capability only ever travels inside lazysnapshot.HTTPFetcher's
// Authorization header.
var newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
	session, err := acquireSession(cfg)
	if err != nil {
		return nil, err
	}
	idx, err := fetchAndParseIndex(ctx, session.fetcher, cfg)
	if err != nil {
		if relErr := session.release(); relErr != nil {
			return nil, fmt.Errorf("ate-checkpointgofer: opening remote file %q: %w (also failed to release the session: %v)", cfg.Name, err, relErr)
		}
		return nil, fmt.Errorf("ate-checkpointgofer: opening remote file %q: %w", cfg.Name, err)
	}
	reader := lazysnapshot.NewReaderAt(idx, session.fetcher, cfg.DataObject, lazysnapshot.ReaderOptions{})
	return &httpRemoteFile{session: session, reader: reader, size: idx.LogicalSize}, nil
}
