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

package lazysnapshot

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

// ErrFrameDigest is returned (wrapped, so errors.Is matches) when a fetched
// frame's compressed bytes do not match its index entry. The frame is never
// decoded when this happens.
var ErrFrameDigest = errors.New("lazysnapshot: frame failed SHA-256 verification")

// ErrFrameLength is returned (wrapped) when a frame decodes without error but
// to a different length than its index entry declares.
var ErrFrameLength = errors.New("lazysnapshot: frame decoded to an unexpected length")

// RangeFetcher reads a byte range of an object in a backing store. FetchRange
// reads exactly len(dst) bytes of object starting at off; a short read is an
// error, not a partial result.
type RangeFetcher interface {
	FetchRange(ctx context.Context, object string, off int64, dst []byte) error
}

// ReaderOptions configures NewReaderAt. The zero value is the default.
type ReaderOptions struct {
	// MaxFetchBytes is how many compressed bytes NewReaderAt will coalesce
	// adjacent frames into one fetch for. Zero (or negative) uses 8 MiB.
	MaxFetchBytes int
	// CacheBytes is the decoded-frame LRU budget: how many decompressed
	// bytes the reader keeps around across ReadAt calls. Charge this to the
	// cgroup the reader runs in. Zero (or negative) uses 32 MiB.
	CacheBytes int64
	// Retries is how many times a fetch is attempted (the first attempt
	// plus up to Retries-1 more) before ReadAt gives up on it, with backoff
	// between attempts. Zero (or negative) uses 3. Callers whose RangeFetcher
	// already performs retries (for example HTTPFetcher) should set Retries: 1
	// so retry counts do not multiply.
	Retries int
	// DecoderConcurrency bounds how many zstd frames this reader may decode in
	// parallel. Zero (or negative) uses 2.
	DecoderConcurrency int
}

// LatencyBucketBounds are the upper bounds (inclusive) of Stats'
// per-fetch latency histogram; a fetch slower than the last bound falls in
// one final, unbounded bucket, so len(Stats.LatencyBuckets) is always
// len(LatencyBucketBounds)+1.
var LatencyBucketBounds = []time.Duration{
	1 * time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond,
	16 * time.Millisecond, 32 * time.Millisecond, 64 * time.Millisecond, 128 * time.Millisecond,
	256 * time.Millisecond, 512 * time.Millisecond, 1024 * time.Millisecond, 2048 * time.Millisecond,
}

// Stats is a snapshot of a ReaderAt's activity, taken with Stats().
type Stats struct {
	// Fetches is how many FetchRange calls have been made, including
	// retried attempts.
	Fetches int64
	// FetchedBytes is how many compressed bytes have been fetched
	// successfully (retried attempts that failed don't count).
	FetchedBytes int64
	// FramesDecoded is how many frames have been verified and decoded.
	FramesDecoded int64
	// CacheHits is how many frame reads were served from the decoded-frame
	// cache without a fetch.
	CacheHits int64
	// DigestFailures is how many frames failed SHA-256 verification.
	DigestFailures int64
	// LatencyBuckets counts fetch attempts by latency, aligned with
	// LatencyBucketBounds plus one final bucket for anything slower.
	LatencyBuckets []int64
	// FirstFetch is when the first fetch was issued, or the zero Time if
	// none has been yet.
	FirstFetch time.Time
}

// frameCache is an LRU of decoded frames, bounded by total decoded bytes
// rather than frame count: frames vary in size, and the budget is a memory
// reservation (see ReaderOptions.CacheBytes), not a count.
type frameCache struct {
	mu       sync.Mutex
	capacity int64
	size     int64
	ll       *list.List
	items    map[int]*list.Element
}

type cacheItem struct {
	frame int
	data  []byte
}

func newFrameCache(capacity int64) *frameCache {
	return &frameCache{capacity: capacity, ll: list.New(), items: make(map[int]*list.Element)}
}

func (c *frameCache) has(frame int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.items[frame]
	return ok
}

func (c *frameCache) get(frame int) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[frame]
	if !ok {
		return nil, false
	}
	c.ll.MoveToFront(e)
	return e.Value.(*cacheItem).data, true
}

// put stores data for frame, evicting the least recently used frames until
// the cache is back within capacity. It always keeps the frame it was just
// given, even if that alone is over capacity: the budget is advisory, a
// frame that was just fetched must still be readable from it.
func (c *frameCache) put(frame int, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[frame]; ok {
		c.size += int64(len(data)) - int64(len(e.Value.(*cacheItem).data))
		e.Value.(*cacheItem).data = data
		c.ll.MoveToFront(e)
	} else {
		e := c.ll.PushFront(&cacheItem{frame: frame, data: data})
		c.items[frame] = e
		c.size += int64(len(data))
	}
	for c.size > c.capacity && c.ll.Len() > 1 {
		back := c.ll.Back()
		it := back.Value.(*cacheItem)
		c.size -= int64(len(it.data))
		delete(c.items, it.frame)
		c.ll.Remove(back)
	}
}

// pendingFrame is one in-flight coalesced fetch, shared by every frame it
// covers (see ReaderAt.ensureFrames): the goroutine that claims it fetches,
// verifies and decodes every frame in the run and stores each in the cache;
// everyone else just waits on done. data holds the run's decoded frames (keyed
// by frame index), written only by the claiming goroutine before it closes
// done: every other reader of data happens after a receive on (or a close of)
// done, so no lock is needed around it (the same reasoning as err).
type pendingFrame struct {
	done chan struct{}
	err  error
	data map[int][]byte
}

// ReaderAt is a verified, cached, random-access reader over a lazy-restore
// object, built from its parsed Index. It implements io.ReaderAt.
type ReaderAt struct {
	idx    *Index
	fetch  RangeFetcher
	object string
	opts   ReaderOptions

	// dec is shared across concurrent DecodeAll calls; DecoderConcurrency sets
	// its internal block-decoder pool size.
	dec *zstd.Decoder

	cache *frameCache

	mu      sync.Mutex
	pending map[int]*pendingFrame
	closed  bool

	fetches        atomic.Int64
	fetchedBytes   atomic.Int64
	framesDecoded  atomic.Int64
	cacheHits      atomic.Int64
	digestFailures atomic.Int64
	firstFetchOnce sync.Once
	firstFetchNano atomic.Int64
	latency        []atomic.Int64
}

// NewReaderAt returns a ReaderAt over dataObject, fetching the ranges idx
// says it needs through f. dataObject is f's object name, not necessarily
// the same string the index was parsed for the caller.
func NewReaderAt(idx *Index, f RangeFetcher, dataObject string, o ReaderOptions) *ReaderAt {
	if o.MaxFetchBytes <= 0 {
		o.MaxFetchBytes = 8 << 20
	}
	if o.CacheBytes <= 0 {
		o.CacheBytes = 32 << 20
	}
	if o.Retries <= 0 {
		o.Retries = 3
	}
	if o.DecoderConcurrency <= 0 {
		o.DecoderConcurrency = 2
	}
	dec, err := zstd.NewReader(nil,
		zstd.WithDecoderMaxMemory(MaxFrameStream),
		zstd.WithDecoderConcurrency(o.DecoderConcurrency),
		zstd.WithDecoderLowmem(true),
	)
	if err != nil {
		// The options above are fixed constants; only a bad option value
		// makes NewReader fail.
		panic(fmt.Sprintf("lazysnapshot: building zstd decoder: %v", err))
	}
	return &ReaderAt{
		idx:     idx,
		fetch:   f,
		object:  dataObject,
		opts:    o,
		dec:     dec,
		cache:   newFrameCache(o.CacheBytes),
		pending: make(map[int]*pendingFrame),
		latency: make([]atomic.Int64, len(LatencyBucketBounds)+1),
	}
}

// ReadAt implements io.ReaderAt, fetching through context.Background(). Use
// ReadAtContext to bound fetches with a caller's context.
func (r *ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return r.ReadAtContext(context.Background(), p, off)
}

// ReadAtContext is ReadAt, with fetches bounded by ctx.
func (r *ReaderAt) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	n, err := r.ReadAtVec(ctx, off, [][]byte{p})
	return int(n), err
}

// ReadAtVec reads a contiguous logical range starting at off and scatters it
// across bufs in order. It plans extents and coalesced frame fetches once for
// the entire vector, clears only holes (not populated bytes), and avoids
// int64 wraparound when the requested range extends past LogicalSize.
func (r *ReaderAt) ReadAtVec(ctx context.Context, off int64, bufs [][]byte) (int64, error) {
	if off < 0 {
		return 0, fmt.Errorf("lazysnapshot: ReadAt: negative offset %d", off)
	}
	if off > r.idx.LogicalSize {
		return 0, io.EOF
	}
	rem := r.idx.LogicalSize - off
	var want int64
	eof := false
	for _, b := range bufs {
		blen := int64(len(b))
		if blen == 0 {
			continue
		}
		if blen > rem-want {
			want = rem
			eof = true
			break
		}
		want += blen
	}
	if want == 0 {
		if eof {
			return 0, io.EOF
		}
		return 0, nil
	}
	end := off + want

	exts := overlappingExtents(r.idx.Extents, off, end)
	var got map[int][]byte
	if len(exts) > 0 {
		needed := neededFrames(r.idx.Frames, exts, off, end)
		var err error
		got, err = r.ensureFrames(ctx, needed)
		if err != nil {
			return 0, err
		}
	}
	if err := r.fillVec(bufs, want, off, exts, end, got); err != nil {
		return 0, err
	}
	if eof {
		return want, io.EOF
	}
	return want, nil
}

// overlappingExtents returns the (contiguous) slice of extents, sorted by
// FileOff, that overlap the file range [off, end).
func overlappingExtents(extents []Extent, off, end int64) []Extent {
	lo := sort.Search(len(extents), func(i int) bool { return extents[i].end() > off })
	hi := lo
	for hi < len(extents) && extents[hi].FileOff < end {
		hi++
	}
	return extents[lo:hi]
}

// frameIndexAt returns the index of the frame containing decompressed stream
// offset streamOff (frames are contiguous in stream order, so this is always
// in range for a streamOff inside [0, StreamSize)).
func frameIndexAt(frames []Frame, streamOff int64) int {
	return sort.Search(len(frames), func(i int) bool {
		f := frames[i]
		return f.StreamOff+int64(f.StreamLen) > streamOff
	})
}

// neededFrames returns, in ascending order with no duplicates, every frame
// index whose decoded bytes are needed to satisfy exts within [off, end).
func neededFrames(frames []Frame, exts []Extent, off, end int64) []int {
	var out []int
	for _, e := range exts {
		a, b := max(off, e.FileOff), min(end, e.end())
		if a >= b {
			continue
		}
		sa := e.StreamOff + (a - e.FileOff)
		sb := sa + (b - a)
		for i := frameIndexAt(frames, sa); i < len(frames) && frames[i].StreamOff < sb; i++ {
			if len(out) == 0 || out[len(out)-1] != i {
				out = append(out, i)
			}
		}
	}
	if len(out) < 2 {
		return out
	}
	sort.Ints(out)
	deduped := out[:1]
	for _, i := range out[1:] {
		if i != deduped[len(deduped)-1] {
			deduped = append(deduped, i)
		}
	}
	return deduped
}

// vecWriter writes sequential bytes or zeros into a slice of destination
// mappings, advancing across slices without copying populated ranges twice.
type vecWriter struct {
	bufs [][]byte
	bi   int
	boff int
}

func (vw *vecWriter) writeZero(n int64) {
	for n > 0 {
		for vw.boff == len(vw.bufs[vw.bi]) {
			vw.bi++
			vw.boff = 0
		}
		take := min(n, int64(len(vw.bufs[vw.bi])-vw.boff))
		clear(vw.bufs[vw.bi][vw.boff : vw.boff+int(take)])
		vw.boff += int(take)
		n -= take
	}
}

func (vw *vecWriter) writeBytes(src []byte) {
	for len(src) > 0 {
		for vw.boff == len(vw.bufs[vw.bi]) {
			vw.bi++
			vw.boff = 0
		}
		take := copy(vw.bufs[vw.bi][vw.boff:], src)
		vw.boff += take
		src = src[take:]
	}
}

// fillVec scatters the decoded bytes of exts within [off, end) into bufs (up
// to total bytes), zero-filling only holes between extents.
func (r *ReaderAt) fillVec(bufs [][]byte, total, off int64, exts []Extent, end int64, got map[int][]byte) error {
	vw := vecWriter{bufs: bufs}
	cursor := off
	for _, e := range exts {
		a, b := max(off, e.FileOff), min(end, e.end())
		if a >= b {
			continue
		}
		if a > cursor {
			vw.writeZero(a - cursor)
			cursor = a
		}
		streamPos := e.StreamOff + (a - e.FileOff)
		for pos := a; pos < b; {
			fi := frameIndexAt(r.idx.Frames, streamPos)
			fr := r.idx.Frames[fi]
			data, ok := got[fi]
			if !ok {
				return fmt.Errorf("lazysnapshot: internal error: frame %d missing from ensureFrames result", fi)
			}
			inFrame := streamPos - fr.StreamOff
			take := min(b-pos, int64(fr.StreamLen)-inFrame)
			vw.writeBytes(data[inFrame : inFrame+take])
			pos += take
			streamPos += take
		}
		cursor = b
	}
	if end > cursor {
		vw.writeZero(end - cursor)
	}
	return nil
}

type claimedRun struct {
	frames []int
	pf     *pendingFrame
}

type pendingWait struct {
	frame int
	pf    *pendingFrame
}

// ensureFrames fetches, verifies and decodes every frame in needed that is
// not already cached, coalescing adjacent uncached frames into runs of at most
// ReaderOptions.MaxFetchBytes compressed bytes. It claims independent uncached
// runs before waiting on overlapping pending frames, rechecks the cache under
// r.mu to avoid a miss-to-lock race, and honors ctx cancellation while waiting.
func (r *ReaderAt) ensureFrames(ctx context.Context, needed []int) (map[int][]byte, error) {
	got := make(map[int][]byte, len(needed))
	var misses []int
	for _, fi := range needed {
		if data, ok := r.cache.get(fi); ok {
			r.cacheHits.Add(1)
			got[fi] = data
			continue
		}
		misses = append(misses, fi)
	}
	if len(misses) == 0 {
		return got, nil
	}

	var (
		runs  []claimedRun
		waits []pendingWait
	)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, fmt.Errorf("lazysnapshot: reader closed")
	}
	for i := 0; i < len(misses); {
		fi := misses[i]
		// Recheck cache under r.mu: another goroutine may have populated the
		// cache and cleared r.pending between our fast-path miss and Lock().
		if data, ok := r.cache.get(fi); ok {
			r.cacheHits.Add(1)
			got[fi] = data
			i++
			continue
		}
		if p, ok := r.pending[fi]; ok {
			waits = append(waits, pendingWait{frame: fi, pf: p})
			i++
			continue
		}
		run := []int{fi}
		runBytes := int64(r.idx.Frames[fi].CompLen)
		j := i + 1
		for j < len(misses) && misses[j] == misses[j-1]+1 {
			nf := misses[j]
			if r.cache.has(nf) {
				break
			}
			if _, inflight := r.pending[nf]; inflight {
				break
			}
			fl := int64(r.idx.Frames[nf].CompLen)
			if runBytes+fl > int64(r.opts.MaxFetchBytes) {
				break
			}
			runBytes += fl
			run = append(run, nf)
			j++
		}
		pf := &pendingFrame{done: make(chan struct{})}
		for _, f := range run {
			r.pending[f] = pf
		}
		runs = append(runs, claimedRun{frames: run, pf: pf})
		i = j
	}
	r.mu.Unlock()

	var fetchErr error
	for idx, cr := range runs {
		if fetchErr != nil {
			r.abortPending(cr.frames, cr.pf, fetchErr)
			continue
		}
		r.fetchRun(ctx, cr.frames, cr.pf)
		if cr.pf.err != nil {
			fetchErr = cr.pf.err
			// Abort remaining claimed runs on subsequent iterations so no
			// concurrent waiter on them can hang.
			continue
		}
		for _, f := range cr.frames {
			got[f] = cr.pf.data[f]
		}
		_ = idx
	}
	if fetchErr != nil {
		return nil, fetchErr
	}

	for _, w := range waits {
		select {
		case <-w.pf.done:
			if w.pf.err != nil {
				return nil, w.pf.err
			}
			got[w.frame] = w.pf.data[w.frame]
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return got, nil
}

func (r *ReaderAt) abortPending(run []int, pf *pendingFrame, err error) {
	pf.err = err
	r.mu.Lock()
	for _, f := range run {
		delete(r.pending, f)
	}
	r.mu.Unlock()
	close(pf.done)
}

// fetchRun fetches, verifies and decodes every frame in run as one range
// request, records each decoded frame in pf.data (for whoever is waiting on
// pf, including the goroutine that called this), stores each in the shared
// cache for future reuse, and reports the result on pf. It always clears run
// from r.pending and closes pf.done before returning.
func (r *ReaderAt) fetchRun(ctx context.Context, run []int, pf *pendingFrame) {
	defer func() {
		r.mu.Lock()
		for _, f := range run {
			delete(r.pending, f)
		}
		r.mu.Unlock()
		close(pf.done)
	}()

	first, last := r.idx.Frames[run[0]], r.idx.Frames[run[len(run)-1]]
	start := r.idx.StreamStart + first.CompOff
	length := last.CompOff + int64(last.CompLen) - first.CompOff
	buf := make([]byte, length)
	if err := r.fetchWithRetry(ctx, start, buf); err != nil {
		pf.err = err
		return
	}

	pf.data = make(map[int][]byte, len(run))
	off := int64(0)
	for _, fi := range run {
		fr := r.idx.Frames[fi]
		comp := buf[off : off+int64(fr.CompLen)]
		off += int64(fr.CompLen)

		sum := sha256.Sum256(comp)
		if sum != fr.SHA256 {
			r.digestFailures.Add(1)
			pf.err = fmt.Errorf("%w (frame %d)", ErrFrameDigest, fi)
			return
		}
		decoded, err := r.dec.DecodeAll(comp, make([]byte, 0, fr.StreamLen))
		if err != nil {
			pf.err = fmt.Errorf("lazysnapshot: decoding frame %d: %w", fi, err)
			return
		}
		if len(decoded) != int(fr.StreamLen) {
			pf.err = fmt.Errorf("%w (frame %d: decoded %d bytes, want %d)", ErrFrameLength, fi, len(decoded), fr.StreamLen)
			return
		}
		r.framesDecoded.Add(1)
		r.cache.put(fi, decoded)
		pf.data[fi] = decoded
	}
}

// fetchWithRetry calls FetchRange for buf at object offset start, retrying
// transient failures up to ReaderOptions.Retries times with jittered
// exponential backoff.
func (r *ReaderAt) fetchWithRetry(ctx context.Context, start int64, buf []byte) error {
	var lastErr error
	for attempt := 0; attempt < r.opts.Retries; attempt++ {
		if attempt > 0 {
			if err := sleepBackoff(ctx, attempt); err != nil {
				return err
			}
		}
		t0 := time.Now()
		r.firstFetchOnce.Do(func() { r.firstFetchNano.Store(t0.UnixNano()) })
		err := r.fetch.FetchRange(ctx, r.object, start, buf)
		r.recordFetch(time.Since(t0), int64(len(buf)), err == nil)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("lazysnapshot: fetching range %d+%d: %w", start, len(buf), err)
		}
	}
	return fmt.Errorf("lazysnapshot: fetching range %d+%d: %w", start, len(buf), lastErr)
}

// sleepBackoff waits before a retry: 20ms * 2^(attempt-1), capped at 500ms,
// with up to 50% jitter, or returns ctx's error if it ends first.
func sleepBackoff(ctx context.Context, attempt int) error {
	base := 20 * time.Millisecond
	for i := 1; i < attempt && base < 500*time.Millisecond; i++ {
		base *= 2
	}
	if base > 500*time.Millisecond {
		base = 500 * time.Millisecond
	}
	d := base + time.Duration(rand.Int64N(int64(base)/2+1))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *ReaderAt) recordFetch(d time.Duration, n int64, ok bool) {
	r.fetches.Add(1)
	if ok {
		r.fetchedBytes.Add(n)
	}
	bucket := len(LatencyBucketBounds)
	for i, bound := range LatencyBucketBounds {
		if d <= bound {
			bucket = i
			break
		}
	}
	r.latency[bucket].Add(1)
}

// Stats returns a snapshot of the reader's activity so far.
func (r *ReaderAt) Stats() Stats {
	buckets := make([]int64, len(r.latency))
	for i := range r.latency {
		buckets[i] = r.latency[i].Load()
	}
	var first time.Time
	if ns := r.firstFetchNano.Load(); ns != 0 {
		first = time.Unix(0, ns)
	}
	return Stats{
		Fetches:        r.fetches.Load(),
		FetchedBytes:   r.fetchedBytes.Load(),
		FramesDecoded:  r.framesDecoded.Load(),
		CacheHits:      r.cacheHits.Load(),
		DigestFailures: r.digestFailures.Load(),
		LatencyBuckets: buckets,
		FirstFetch:     first,
	}
}

// Close releases the reader's decoder. The caller must not have a ReadAt (or
// ReadAtContext) call in flight when it calls Close.
func (r *ReaderAt) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.dec.Close()
	return nil
}
