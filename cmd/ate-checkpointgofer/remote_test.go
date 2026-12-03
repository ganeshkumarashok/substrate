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
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// fakeRemoteFile is a trivial in-memory remoteFile, standing in for the
// integration phase's pkg/lazysnapshot-backed implementation. It is also
// used (via newRemoteFile substitution) by server_test.go's end-to-end test
// of the remote path, since this unit does not implement real remote
// fetching (see remote.go).
type fakeRemoteFile struct {
	data   []byte
	closed bool
}

func (f *fakeRemoteFile) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(f.data).ReadAt(p, off)
}

func (f *fakeRemoteFile) Size() int64 { return int64(len(f.data)) }

func (f *fakeRemoteFile) Close() error {
	f.closed = true
	return nil
}

var _ remoteFile = (*fakeRemoteFile)(nil)

// expiredContext returns a context that is already past its deadline, so
// that lazysnapshot.HTTPFetcher's own retry-with-backoff loop (FetchRange,
// client.go) observes ctx.Done() immediately instead of actually sleeping
// between retries: the two tests below exercise the real (non-substituted)
// newRemoteFile against a socket nothing is listening on, and without this
// they would otherwise spend real wall-clock time (up to a couple of
// seconds) retrying a connection that was never going to succeed.
func expiredContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	t.Cleanup(cancel)
	<-ctx.Done()
	return ctx
}

func TestNewRemoteFileDefaultFailsClosed(t *testing.T) {
	requireNoSharedSession(t)
	rf, err := newRemoteFile(expiredContext(t), remoteFileConfig{Name: "pages.img"})
	if err == nil {
		t.Fatal("newRemoteFile against no listening plugin succeeded, want error (S7: fail closed)")
	}
	if rf != nil {
		t.Errorf("newRemoteFile returned non-nil remoteFile alongside an error")
	}
	if !strings.Contains(err.Error(), "pages.img") {
		t.Errorf("error = %v, want it to name the requested file", err)
	}
}

func TestNewRemoteFileDefaultNeverLeaksCapability(t *testing.T) {
	requireNoSharedSession(t)
	const secretMarker = "do-not-leak-this-capability"
	_, err := newRemoteFile(expiredContext(t), remoteFileConfig{
		Name:       "pages.img",
		Capability: []byte(secretMarker),
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("error leaked the capability: %v", err)
	}
}

func TestRemoteFileSeamSubstitution(t *testing.T) {
	// Demonstrates the contract the integration phase relies on: tests (and
	// eventually remote.go's own production constructor) can swap
	// newRemoteFile for the duration of a test and restore it afterwards.
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })

	want := []byte("hello world, this is a fake remote pages.img")
	fake := &fakeRemoteFile{data: want}
	var gotCfg remoteFileConfig
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		gotCfg = cfg
		return fake, nil
	}

	rf, err := newRemoteFile(context.Background(), remoteFileConfig{Name: "pages.img", DataObject: "pages.img.zstd"})
	if err != nil {
		t.Fatalf("newRemoteFile: %v", err)
	}
	if gotCfg.Name != "pages.img" || gotCfg.DataObject != "pages.img.zstd" {
		t.Errorf("config not passed through: %+v", gotCfg)
	}
	if rf.Size() != int64(len(want)) {
		t.Errorf("Size() = %d, want %d", rf.Size(), len(want))
	}
	got := make([]byte, len(want))
	if _, err := rf.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ReadAt = %q, want %q", got, want)
	}
	if err := rf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !fake.closed {
		t.Errorf("Close did not mark the fake closed")
	}
}

func TestRemoteFileSeamPropagatesConstructorError(t *testing.T) {
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })
	wantErr := errors.New("plugin unreachable")
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		return nil, wantErr
	}
	_, err := newRemoteFile(context.Background(), remoteFileConfig{Name: "pages.img"})
	if !errors.Is(err, wantErr) {
		t.Errorf("err = %v, want %v", err, wantErr)
	}
}

// requireNoSharedSession fails t if a previous test leaked a non-nil
// sharedSession (every test below that acquires one must also release it),
// and forces it back to nil on cleanup regardless, so one test's bug can't
// cascade into every test that runs after it.
func requireNoSharedSession(t *testing.T) {
	t.Helper()
	sharedSessionMu.Lock()
	leaked := sharedSession != nil
	sharedSessionMu.Unlock()
	if leaked {
		t.Fatal("a previous test left sharedSession non-nil; every acquireSession needs a matching release")
	}
	t.Cleanup(func() {
		sharedSessionMu.Lock()
		sharedSession = nil
		sharedSessionMu.Unlock()
	})
}

// fakeSessionFetcher is an in-memory sessionFetcher: a fixed set of named
// objects, served by exact byte range, plus a Close call counter - enough to
// exercise fetchAndParseIndex, acquireSession/release's refcounting, and
// httpRemoteFile's stats/timings without a real socket or TLS.
type fakeSessionFetcher struct {
	mu      sync.Mutex
	objects map[string][]byte
	calls   []fetchCall
	closed  int
}

type fetchCall struct {
	object   string
	off, len int64
}

func (f *fakeSessionFetcher) FetchRange(_ context.Context, object string, off int64, dst []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fetchCall{object: object, off: off, len: int64(len(dst))})
	data, ok := f.objects[object]
	if !ok {
		return fmt.Errorf("fakeSessionFetcher: unknown object %q", object)
	}
	if off < 0 || off+int64(len(dst)) > int64(len(data)) {
		return fmt.Errorf("fakeSessionFetcher: range [%d,%d) out of bounds for %d-byte object %q", off, off+int64(len(dst)), len(data), object)
	}
	copy(dst, data[off:off+int64(len(dst))])
	return nil
}

func (f *fakeSessionFetcher) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return nil
}

var _ sessionFetcher = (*fakeSessionFetcher)(nil)

// buildIndexedFixture zstd-compresses data as a single plain-layout frame
// and marshals a matching `.zidx` index with pkg/lazysnapshot's own exported
// IndexBuilder, so these tests exercise fetchAndParseIndex and ReaderAt
// against exactly the bytes a real SendFileIndexed upload (unit A) and a
// real ParseIndex (units A/C) would produce and accept, not a hand-rolled
// stand-in format.
func buildIndexedFixture(t *testing.T, data []byte) (dataObject, indexObject []byte, indexSHA256 [32]byte) {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	defer enc.Close()
	compressed := enc.EncodeAll(data, nil)

	var b lazysnapshot.IndexBuilder
	if err := b.AddFrame(len(compressed), len(data), sha256.Sum256(compressed)); err != nil {
		t.Fatalf("AddFrame: %v", err)
	}
	if err := b.SetPlain(int64(len(data))); err != nil {
		t.Fatalf("SetPlain: %v", err)
	}
	idxBytes, digest, err := b.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return compressed, idxBytes, digest
}

// TestFetchAndParseIndexRoundTrip checks the two-stage fetch (header, then
// exactly the computed remainder) against a real index, and that the result
// parses and describes the fixture correctly.
func TestFetchAndParseIndexRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte("remote-index-round-trip "), 1000)
	dataObj, idxObj, digest := buildIndexedFixture(t, data)

	fetcher := &fakeSessionFetcher{objects: map[string][]byte{
		"pages.img.zstd": dataObj,
		"pages.img.zidx": idxObj,
	}}
	cfg := remoteFileConfig{IndexObject: "pages.img.zidx", IndexSHA256: digest}
	idx, err := fetchAndParseIndex(t.Context(), fetcher, cfg)
	if err != nil {
		t.Fatalf("fetchAndParseIndex: %v", err)
	}
	if idx.LogicalSize != int64(len(data)) {
		t.Errorf("LogicalSize = %d, want %d", idx.LogicalSize, len(data))
	}

	fetcher.mu.Lock()
	calls := append([]fetchCall(nil), fetcher.calls...)
	fetcher.mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("fetchAndParseIndex made %d FetchRange calls, want 2 (header, then remainder)", len(calls))
	}
	if calls[0].off != 0 || calls[0].len != lazysnapshot.HeaderBytes {
		t.Errorf("first call = %+v, want off=0 len=%d", calls[0], lazysnapshot.HeaderBytes)
	}
	if calls[1].off != lazysnapshot.HeaderBytes || calls[1].len != int64(len(idxObj))-lazysnapshot.HeaderBytes {
		t.Errorf("second call = %+v, want off=%d len=%d", calls[1], lazysnapshot.HeaderBytes, int64(len(idxObj))-lazysnapshot.HeaderBytes)
	}
}

// TestFetchAndParseIndexRejectsDigestMismatch checks that a wrong
// IndexSHA256 - the manifest's recorded digest disagreeing with the bytes a
// (possibly compromised) backend actually served - is an error, never a
// parsed Index (S3).
func TestFetchAndParseIndexRejectsDigestMismatch(t *testing.T) {
	data := []byte("short file")
	dataObj, idxObj, digest := buildIndexedFixture(t, data)
	digest[0] ^= 0xFF // corrupt it.

	fetcher := &fakeSessionFetcher{objects: map[string][]byte{"d": dataObj, "i": idxObj}}
	if _, err := fetchAndParseIndex(t.Context(), fetcher, remoteFileConfig{IndexObject: "i", IndexSHA256: digest}); err == nil {
		t.Fatal("fetchAndParseIndex with a mismatched digest succeeded, want error")
	}
}

// TestNewRemoteFileRoundTripAndSessionSharing is this file's main happy-path
// test: it substitutes newHTTPFetcher (not newRemoteFile) so that the real
// newRemoteFile, acquireSession/release, and httpRemoteFile logic all run
// for real, against a fake in-memory session. Two remoteFiles are opened
// (standing in for two configured remote checkpoint files sharing the one
// process-wide session), and the test checks: both share exactly one
// fakeSessionFetcher (one newHTTPFetcher call), reading each back through
// the real lazysnapshot.ReaderAt reproduces the source bytes, Stats()
// reports sensible timings and counts after a read, and the shared session
// is only closed (DELETE) once, when the last remoteFile closes.
func TestNewRemoteFileRoundTripAndSessionSharing(t *testing.T) {
	requireNoSharedSession(t)
	dataA, idxA, digestA := buildIndexedFixture(t, bytes.Repeat([]byte("A"), 5000))
	dataB, idxB, digestB := buildIndexedFixture(t, bytes.Repeat([]byte("B"), 7000))
	fetcher := &fakeSessionFetcher{objects: map[string][]byte{
		"a.zstd": dataA, "a.zidx": idxA,
		"b.zstd": dataB, "b.zidx": idxB,
	}}

	origNewHTTPFetcher := newHTTPFetcher
	t.Cleanup(func() { newHTTPFetcher = origNewHTTPFetcher })
	fetcherCalls := 0
	newHTTPFetcher = func(socket string, certSHA256 []byte, session string, capability []byte) sessionFetcher {
		fetcherCalls++
		return fetcher
	}

	base := remoteFileConfig{Socket: "sock", Session: "sess-shared", Capability: []byte("cap")}
	cfgA := base
	cfgA.Name, cfgA.DataObject, cfgA.IndexObject, cfgA.IndexSHA256 = "a", "a.zstd", "a.zidx", digestA
	cfgB := base
	cfgB.Name, cfgB.DataObject, cfgB.IndexObject, cfgB.IndexSHA256 = "b", "b.zstd", "b.zidx", digestB

	rfA, err := newRemoteFile(t.Context(), cfgA)
	if err != nil {
		t.Fatalf("newRemoteFile(a): %v", err)
	}
	rfB, err := newRemoteFile(t.Context(), cfgB)
	if err != nil {
		t.Fatalf("newRemoteFile(b): %v", err)
	}
	if fetcherCalls != 1 {
		t.Errorf("newHTTPFetcher called %d times, want 1 (one shared session)", fetcherCalls)
	}

	gotA := make([]byte, rfA.Size())
	if _, err := rfA.ReadAt(gotA, 0); err != nil {
		t.Fatalf("ReadAt(a): %v", err)
	}
	if !bytes.Equal(gotA, bytes.Repeat([]byte("A"), 5000)) {
		t.Error("round-tripped content for a does not match the source")
	}

	sp, ok := rfA.(remoteFileStatsProvider)
	if !ok {
		t.Fatal("httpRemoteFile does not implement remoteFileStatsProvider")
	}
	st := sp.Stats()
	if st.FramesDecoded == 0 {
		t.Error("Stats().FramesDecoded = 0 after a successful read")
	}
	if st.BytesServed != int64(len(gotA)) {
		t.Errorf("Stats().BytesServed = %d, want %d", st.BytesServed, len(gotA))
	}
	if st.FirstReadAt.IsZero() {
		t.Error("Stats().FirstReadAt is zero after a read")
	}
	if st.LastByteAt.IsZero() {
		t.Error("Stats().LastByteAt is zero after a read")
	}
	if st.DigestFailures != 0 {
		t.Errorf("Stats().DigestFailures = %d, want 0", st.DigestFailures)
	}

	if err := rfA.Close(); err != nil {
		t.Fatalf("Close(a): %v", err)
	}
	fetcher.mu.Lock()
	closedAfterA := fetcher.closed
	fetcher.mu.Unlock()
	if closedAfterA != 0 {
		t.Errorf("fetcher closed %d times after closing only the first of two remoteFiles, want 0", closedAfterA)
	}

	gotB := make([]byte, rfB.Size())
	if _, err := rfB.ReadAt(gotB, 0); err != nil {
		t.Fatalf("ReadAt(b) after a's close: %v", err)
	}
	if !bytes.Equal(gotB, bytes.Repeat([]byte("B"), 7000)) {
		t.Error("round-tripped content for b (after a closed) does not match the source")
	}

	if err := rfB.Close(); err != nil {
		t.Fatalf("Close(b): %v", err)
	}
	fetcher.mu.Lock()
	closedAfterB := fetcher.closed
	fetcher.mu.Unlock()
	if closedAfterB != 1 {
		t.Errorf("fetcher closed %d times after both remoteFiles closed, want exactly 1", closedAfterB)
	}

	// Close is idempotent.
	if err := rfA.Close(); err != nil {
		t.Errorf("second Close(a): %v", err)
	}
	fetcher.mu.Lock()
	closedAfterExtra := fetcher.closed
	fetcher.mu.Unlock()
	if closedAfterExtra != 1 {
		t.Errorf("fetcher closed %d times after a redundant Close, want still 1", closedAfterExtra)
	}
}

// TestAcquireSessionRejectsAConflictingConfig checks the internal-error path
// in acquireSession: a second, different (socket/cert/session/capability)
// tuple requested while the first is still held is refused rather than
// silently replacing (and thereby orphaning) the session every already-open
// remoteFile depends on.
func TestAcquireSessionRejectsAConflictingConfig(t *testing.T) {
	requireNoSharedSession(t)
	origNewHTTPFetcher := newHTTPFetcher
	t.Cleanup(func() { newHTTPFetcher = origNewHTTPFetcher })
	fakes := map[string]*fakeSessionFetcher{}
	newHTTPFetcher = func(socket string, certSHA256 []byte, session string, capability []byte) sessionFetcher {
		f := &fakeSessionFetcher{objects: map[string][]byte{}}
		fakes[session] = f
		return f
	}

	s1, err := acquireSession(remoteFileConfig{Name: "first", Session: "sess-1"})
	if err != nil {
		t.Fatalf("acquireSession(sess-1): %v", err)
	}
	if _, err := acquireSession(remoteFileConfig{Name: "second", Session: "sess-2"}); err == nil {
		t.Fatal("acquireSession with a different session while one is held succeeded, want error")
	} else if !strings.Contains(err.Error(), "second") {
		t.Errorf("error = %v, want it to name the conflicting request", err)
	}

	if err := s1.release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	// Now that sess-1 is released, sess-2 may be acquired.
	s2, err := acquireSession(remoteFileConfig{Name: "second", Session: "sess-2"})
	if err != nil {
		t.Fatalf("acquireSession(sess-2) after releasing sess-1: %v", err)
	}
	if err := s2.release(); err != nil {
		t.Fatalf("release: %v", err)
	}
}
