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
	// IndexSize, when positive, lets fetchAndParseIndex fetch the entire
	// index in one request instead of probing the 56-byte header first.
	IndexSize int64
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

// maxIndexChunkBytes matches the read server's 16 MiB single-range cap so a
// valid >16 MiB index (up to lazysnapshot.MaxIndexBytes = 64 MiB) is fetched
// in bounded wire ranges regardless of the underlying RangeFetcher.
const maxIndexChunkBytes = 16 << 20

func fetchRangeChunked(ctx context.Context, f lazysnapshot.RangeFetcher, object string, off int64, dst []byte) error {
	for done := 0; done < len(dst); {
		chunk := min(len(dst)-done, maxIndexChunkBytes)
		if err := f.FetchRange(ctx, object, off+int64(done), dst[done:done+chunk]); err != nil {
			return err
		}
		done += chunk
	}
	return nil
}

// fetchAndParseIndex fetches cfg.IndexObject through f and parses it against
// cfg.IndexSHA256. When cfg.IndexSize is known, it fetches the entire index in
// one (chunked if >16 MiB) pass; otherwise it reads the fixed-size header
// first, computes the total length with lazysnapshot.IndexLength, and fetches
// the remainder in bounded <= 16 MiB chunks.
func fetchAndParseIndex(ctx context.Context, f lazysnapshot.RangeFetcher, cfg remoteFileConfig) (*lazysnapshot.Index, error) {
	if cfg.IndexSize > 0 {
		if cfg.IndexSize > lazysnapshot.MaxIndexBytes {
			return nil, fmt.Errorf("index size %d exceeds %d byte limit", cfg.IndexSize, lazysnapshot.MaxIndexBytes)
		}
		buf := make([]byte, cfg.IndexSize)
		if err := fetchRangeChunked(ctx, f, cfg.IndexObject, 0, buf); err != nil {
			return nil, fmt.Errorf("fetching index: %w", err)
		}
		idx, err := lazysnapshot.ParseIndex(buf, cfg.IndexSHA256)
		if err != nil {
			return nil, fmt.Errorf("parsing index: %w", err)
		}
		return idx, nil
	}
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
		if err := fetchRangeChunked(ctx, f, cfg.IndexObject, int64(len(header)), buf[len(header):]); err != nil {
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
// track itself.
type remoteFileStats struct {
	Fetches        int64     `json:"fetches"`
	FetchedBytes   int64     `json:"fetched_bytes"`
	FramesDecoded  int64     `json:"frames_decoded"`
	CacheHits      int64     `json:"cache_hits"`
	DigestFailures int64     `json:"digest_failures"`
	BytesServed    int64     `json:"bytes_served"`
	Submissions    int64     `json:"submissions,omitempty"`
	Iovecs         int64     `json:"iovecs,omitempty"`
	LatencyBuckets []int64   `json:"latency_buckets,omitempty"`
	FirstFetch     time.Time `json:"first_fetch,omitempty"`
	FirstReadAt    time.Time `json:"first_read_at,omitempty"`
	LastByteAt     time.Time `json:"last_byte_at,omitempty"`
}

// vecRemoteFile is an optional extension of remoteFile for implementations
// (such as httpRemoteFile) that can plan a multi-iovec AddReadv in one pass
// with context cancellation.
type vecRemoteFile interface {
	ReadAtVec(ctx context.Context, off int64, bufs [][]byte) (int64, error)
}

// remoteFileStatsProvider is implemented by httpRemoteFile.
type remoteFileStatsProvider interface {
	Stats() remoteFileStats
}

// httpRemoteFile is the production remoteFile: an io.ReaderAt (and
// vecRemoteFile) over one indexed checkpoint file, backed by a
// *lazysnapshot.ReaderAt reading through this process's single shared
// remoteSession.
type httpRemoteFile struct {
	session *remoteSession
	reader  *lazysnapshot.ReaderAt
	size    int64

	firstReadOnce sync.Once
	firstReadNano atomic.Int64
	lastByteNano  atomic.Int64
	bytesServed   atomic.Int64
	submissions   atomic.Int64
	iovecs        atomic.Int64

	closeOnce sync.Once
	closeErr  error
}

// ReadAt implements io.ReaderAt, delegating to ReadAtVec.
func (f *httpRemoteFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.ReadAtVec(context.Background(), off, [][]byte{p})
	return int(n), err
}

// ReadAtVec implements vecRemoteFile: one coalesced source plan across bufs,
// bounded by ctx.
func (f *httpRemoteFile) ReadAtVec(ctx context.Context, off int64, bufs [][]byte) (int64, error) {
	f.firstReadOnce.Do(func() { f.firstReadNano.Store(time.Now().UnixNano()) })
	f.submissions.Add(1)
	f.iovecs.Add(int64(len(bufs)))
	n, err := f.reader.ReadAtVec(ctx, off, bufs)
	if n > 0 {
		f.bytesServed.Add(n)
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
		Submissions:    f.submissions.Load(),
		Iovecs:         f.iovecs.Load(),
		LatencyBuckets: rs.LatencyBuckets,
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
var _ vecRemoteFile = (*httpRemoteFile)(nil)
var _ remoteFileStatsProvider = (*httpRemoteFile)(nil)

// newRemoteFile acquires this process's one shared plugin read session,
// fetches and verifies cfg's index object against cfg.IndexSHA256, and returns
// a ReaderAt over cfg.DataObject through that same session.
//
// Retries is set to 1 because lazysnapshot.HTTPFetcher already performs
// bounded retries; setting >1 would multiply retry counts and stall shutdown.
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
	reader := lazysnapshot.NewReaderAt(idx, session.fetcher, cfg.DataObject, lazysnapshot.ReaderOptions{
		Retries:            1,
		DecoderConcurrency: 2,
	})
	return &httpRemoteFile{session: session, reader: reader, size: idx.LogicalSize}, nil
}
