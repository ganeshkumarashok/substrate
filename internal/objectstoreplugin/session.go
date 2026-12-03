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

package objectstoreplugin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// Lazy-restore read sessions (spec: lazy-restore/impl/spec.md §3.2). A session
// is a time-limited, read-only grant to fetch byte ranges of a fixed set of
// objects in one snapshot, issued by OpenReadSession after the same
// authorization FetchSnapshot runs, and consumed by the read server
// (readserver.go) over its own TLS Unix socket rather than this plugin's node
// socket. The table here is the single source of truth both sides use: the
// gRPC handlers in this file create and remove rows, and the read server
// looks rows up for every HTTP request.
const (
	// sessionIDBytes is the length of a session id (spec: 16 random bytes,
	// hex-encoded so it is safe in a URL path).
	sessionIDBytes = 16
	// capabilityBytes is the length of a session's secret (S1: 256-bit
	// CSPRNG).
	capabilityBytes = 32

	// defaultSessionTTL and maxSessionTTL bound how long a session may stay
	// open from an OpenReadSession request that gives no ttl_seconds, or one
	// past the maximum (spec: default 15 min, max 30 min; S1).
	defaultSessionTTL = 15 * time.Minute
	maxSessionTTL     = 30 * time.Minute

	// defaultIdleTimeout closes a session that goes this long without a
	// successful read (spec: "idle timeout ... 5 min without reads").
	defaultIdleTimeout = 5 * time.Minute

	// defaultDeleteGrace is how long a session stays reachable for reads after
	// DELETE/CloseReadSession (spec: "idle timeout 60 s after DELETE"), so a
	// read already in flight on the read server (gVisor's async page loader
	// can race ate-checkpointgofer's Destroy()) is not refused just because it
	// lost that race. closeLocked only ever shortens a session's idle
	// deadline to this much from now, never lengthens it.
	defaultDeleteGrace = 60 * time.Second

	// defaultByteBudget is the per-session cap on bytes served when the
	// plugin has no cheaper way to learn the referenced objects' sizes ahead
	// of time, or when sizedByteBudget's 3x computation would overflow or
	// the known sum is non-positive (spec: "byte budget ... else 64 GiB").
	// See readsession.go's OpenReadSession and sizedByteBudget: the common
	// case (every object already exists, which a real lazy restore's
	// manifest guarantees) instead gets the tighter, size-derived budget
	// below, learned for free from the same 1-byte range probe
	// OpenReadSession already issues for authorization (Content-Range /
	// SizeReporter), plus one more such probe per additional object.
	defaultByteBudget = 64 << 30

	// byteBudgetMultiple is how many times over the session's objects' real,
	// known total size its byte budget is set to, per spec section 3.2: "3 x
	// Σ object sizes once known". Headroom over 1x covers legitimate re-reads
	// of the same bytes within one session — a retried fetch after a
	// transient error, and gVisor's own overlapping page-in requests, both
	// never coalesced by the plugin itself — not just a single linear pass
	// over every object.
	byteBudgetMultiple = 3

	// sessionConcurrency is the per-session cap on reads in flight (spec: 32).
	sessionConcurrency = 32

	// maxOpenSessions and maxInFlightReads are the plugin-wide caps (spec:
	// "Global caps: ≤ 256 sessions, ≤ 128 in-flight reads").
	maxOpenSessions  = 256
	maxInFlightReads = 128
)

// Sentinel errors acquireRead and the session table return. The read server
// maps each to an HTTP status; errSessionNotFound covers every reason a read
// must be refused without telling the caller which (S6: "unknown session,
// expired session and bad capability all return the same 404").
var (
	errSessionNotFound = errors.New("read session not found, expired, or capability does not match")
	errSessionOverload = errors.New("read session or server is at capacity")
	errSessionBudget   = errors.New("read session byte budget exhausted")
	errTooManySessions = errors.New("too many open read sessions")
	errRandomSource    = errors.New("could not generate a session id or capability")
)

// session is one open read session. Fields above the mutable block are set
// once at open and never change; sessionTable.mu guards the rest, including
// cross-cutting counters on the table itself, so one lock protects a
// session's bookkeeping and the plugin-wide caps together.
type session struct {
	id             string
	capabilityHash [32]byte
	bucket         string
	// objectKeys maps each object name the session may read (exactly as given
	// to OpenReadSession, e.g. "pages.img.zstd") to its full backend key
	// within bucket. Presence in this map is the only authorization check for
	// which objects a session may read: a name absent from it is refused
	// exactly like an unknown session, so probing session A for an object
	// only session B was granted learns nothing.
	objectKeys map[string]string
	transfer   *transfer

	// atespace, owner and name are for logs only (readserver.go's
	// logReadFailure, readsession.go's RPC logs): never the raw snapshot URI,
	// so a log line never carries a full bucket path.
	atespace string
	owner    string
	name     string

	expiry time.Time

	// Guarded by the owning sessionTable's mu.
	idleDeadline time.Time
	// closed marks a session DELETE/CloseReadSession has been requested for
	// (closeLocked). It does not remove the row or refuse reads by itself:
	// acquireRead and reapLocked still go by idleDeadline and expiry alone, so
	// a read already in flight when DELETE arrived, or one that merely races
	// it, still succeeds inside the grace window closeLocked already brought
	// idleDeadline in to (spec 3.2: "idle timeout 60 s after DELETE"). What
	// closed changes is that a successful read no longer pushes idleDeadline
	// back out (or DELETE would never actually take effect against a session
	// still being read), and that a second close attempt is refused (S6:
	// uniform refusal), instead of succeeding again.
	closed      bool
	inFlight    int
	bytesServed int64
	byteBudget  int64
}

// sessionTable holds every open read session. The zero value is not usable;
// construct with newSessionTable. Tests in this package build one directly
// with a fake now and shorter timeouts to exercise expiry and idling without
// sleeping.
type sessionTable struct {
	mu       sync.Mutex
	byID     map[string]*session
	inFlight int

	now         func() time.Time
	idleTimeout time.Duration
	// deleteGrace is how long a closed session stays reachable for reads
	// (closeLocked); see defaultDeleteGrace.
	deleteGrace time.Duration
	byteBudget  int64
	concurrency int
	maxSessions int
	maxInFlight int
}

// newSessionTable returns a table with the spec's defaults.
func newSessionTable() *sessionTable {
	return &sessionTable{
		byID:        map[string]*session{},
		now:         time.Now,
		idleTimeout: defaultIdleTimeout,
		deleteGrace: defaultDeleteGrace,
		byteBudget:  defaultByteBudget,
		concurrency: sessionConcurrency,
		maxSessions: maxOpenSessions,
		maxInFlight: maxInFlightReads,
	}
}

// unknownObjectBytes is what a caller passes to openSession's
// knownObjectBytes parameter when it could not learn the session's objects'
// total size (readsession.go's sumRemainingObjectSizes): every real size is
// non-negative, so this sentinel can never be confused with one.
const unknownObjectBytes = -1

// sizedByteBudget turns a (possibly unknown) known total object size into the
// byte budget a new session opens with: byteBudgetMultiple times that size
// when it is known and positive and the multiplication does not overflow
// int64, or the table's flat defaultByteBudget otherwise (spec 3.2: "byte
// budget (default 3 x Σ object sizes once known, else 64 GiB)"). A
// known-but-zero sum (every object reported empty) also falls back to the
// flat default rather than opening a session that can serve zero bytes of a
// real read before its own budget check refuses it: genuinely empty
// checkpoint objects are not a case lazy restore's design is trying to make
// faster, and a self-inflicted zero-byte DoS on a legitimate restore would
// be a strictly worse outcome than the generous flat cap.
func (t *sessionTable) sizedByteBudget(knownObjectBytes int64) int64 {
	if knownObjectBytes <= 0 {
		return t.byteBudget
	}
	if knownObjectBytes > math.MaxInt64/byteBudgetMultiple {
		return t.byteBudget
	}
	return knownObjectBytes * byteBudgetMultiple
}

// openSession generates a fresh id and capability, stores a new session row
// scoped to bucket and objectKeys, and returns the id and the plaintext
// capability (the only time it exists outside this table: the caller hands it
// to atelet over the gRPC connection it already trusts, and from then on only
// its SHA-256 is kept). It fails closed with errTooManySessions once
// maxSessions rows are open. knownObjectBytes is the sum of the session's
// objects' real sizes if the caller learned them (readsession.go), or
// unknownObjectBytes; see sizedByteBudget for how it becomes the session's
// byte budget.
func (t *sessionTable) openSession(bucket string, objectKeys map[string]string, tr *transfer, ttl time.Duration, atespace, owner, name string, knownObjectBytes int64) (id string, capability []byte, err error) {
	idRaw := make([]byte, sessionIDBytes)
	if _, err := rand.Read(idRaw); err != nil {
		return "", nil, fmt.Errorf("%w: %v", errRandomSource, err)
	}
	capability = make([]byte, capabilityBytes)
	if _, err := rand.Read(capability); err != nil {
		return "", nil, fmt.Errorf("%w: %v", errRandomSource, err)
	}
	hash := sha256.Sum256(capability)
	id = hex.EncodeToString(idRaw)
	now := t.now()

	s := &session{
		id:             id,
		capabilityHash: hash,
		bucket:         bucket,
		objectKeys:     objectKeys,
		transfer:       tr,
		atespace:       atespace,
		owner:          owner,
		name:           name,
		expiry:         now.Add(ttl),
		idleDeadline:   now.Add(t.idleTimeout),
		byteBudget:     t.sizedByteBudget(knownObjectBytes),
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.reapLocked(now)
	if len(t.byID) >= t.maxSessions {
		return "", nil, errTooManySessions
	}
	t.byID[id] = s
	return id, capability, nil
}

// closeByID marks a session closed, the way CloseReadSession does over the
// plugin's already-authenticated node socket: no capability is presented or
// needed there, and marking an unknown or already-closed session is not an
// error (idempotent, like every other RPC this plugin serves). See
// closeLocked for what "closed" means: the row is not removed outright.
func (t *sessionTable) closeByID(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked(id)
}

// closeWithCapability closes a session only if id is open and not already
// closed and capability matches its stored hash, the way the read server's
// DELETE route does: reachable by any worker pod on the node, so closing
// someone else's session needs the same proof of authorization a read does.
// It reports whether this call closed the session; the caller maps false to
// the same 404 a bad read gets, including for a session already closed by an
// earlier DELETE (S6: uniform refusal of a second close), even though that
// session's row may still be sitting in its grace period.
func (t *sessionTable) closeWithCapability(id string, capability []byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.byID[id]
	if !ok || s.closed || !validCapability(s.capabilityHash, capability) {
		return false
	}
	t.closeLocked(id)
	return true
}

// closeLocked marks id closed and brings its idle deadline in to at most
// t.deleteGrace from now, but never pushes it back out: a session already due
// to idle out sooner (or past its idle deadline or expiry already) keeps that
// sooner time, so DELETE always only shortens a session's remaining life
// (spec 3.2: "idle timeout 60 s after DELETE"). The row itself is left for
// acquireRead and reapLocked to drop once that deadline passes, so a read
// already racing the DELETE (or one merely issued moments after it) still
// succeeds instead of 404ing. A missing id is a no-op: closeByID and
// closeWithCapability are each idempotent on their own terms. t.mu must be
// held.
func (t *sessionTable) closeLocked(id string) {
	s, ok := t.byID[id]
	if !ok {
		return
	}
	s.closed = true
	if grace := t.now().Add(t.deleteGrace); s.idleDeadline.After(grace) {
		s.idleDeadline = grace
	}
}

// acquireRead validates id, capability and object against the session table
// and, if they check out and the session has room, reserves n bytes of its
// budget and one concurrency slot (both session-local and plugin-wide) and
// returns the session and a release func the caller must call exactly once
// when the read is done, success or not. Every rejection before the object
// lookup is errSessionNotFound, on purpose: an unknown id, an expired or
// idled-out session (including one past the grace period closeLocked brought
// its idle deadline in to), and a capability that does not hash to the stored
// value are indistinguishable to the caller (S6). A session marked closed but
// still inside that grace period is not rejected here at all: it is read like
// any other open session, just one whose idle deadline a success below does
// not extend.
func (t *sessionTable) acquireRead(id string, capability []byte, object string, n int64) (*session, func(), error) {
	now := t.now()
	t.mu.Lock()
	s, ok := t.byID[id]
	if ok && (!now.Before(s.expiry) || !now.Before(s.idleDeadline)) {
		delete(t.byID, id)
		ok = false
	}
	if ok && !validCapability(s.capabilityHash, capability) {
		ok = false
	}
	if !ok {
		t.mu.Unlock()
		return nil, nil, errSessionNotFound
	}
	if _, allowed := s.objectKeys[object]; !allowed {
		t.mu.Unlock()
		return nil, nil, errSessionNotFound
	}
	if t.inFlight >= t.maxInFlight || s.inFlight >= t.concurrency {
		t.mu.Unlock()
		return nil, nil, errSessionOverload
	}
	if n < 0 || s.bytesServed > s.byteBudget-n {
		t.mu.Unlock()
		return nil, nil, errSessionBudget
	}
	s.inFlight++
	t.inFlight++
	s.bytesServed += n
	if !s.closed {
		s.idleDeadline = now.Add(t.idleTimeout)
	}
	t.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			t.mu.Lock()
			s.inFlight--
			t.inFlight--
			t.mu.Unlock()
		})
	}
	return s, release, nil
}

// reapLocked drops sessions that are expired or idled out (including one
// closeLocked marked closed, once its shortened grace-period deadline passes)
// and have no read in flight. Called opportunistically from openSession so a
// long-lived plugin does not lose its session budget to callers that vanish
// without closing (a crashed gofer, a killed worker pod); acquireRead also reaps the
// one row it looks at. t.mu must be held.
func (t *sessionTable) reapLocked(now time.Time) {
	for id, s := range t.byID {
		if s.inFlight == 0 && (!now.Before(s.expiry) || !now.Before(s.idleDeadline)) {
			delete(t.byID, id)
		}
	}
}

// reap runs reapLocked under the table's lock, for a caller outside this
// package's tests, such as a periodic sweep.
func (t *sessionTable) reap() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reapLocked(t.now())
}

// validCapability reports whether presented hashes to stored, in constant
// time (S1).
func validCapability(stored [32]byte, presented []byte) bool {
	sum := sha256.Sum256(presented)
	return subtle.ConstantTimeCompare(sum[:], stored[:]) == 1
}
