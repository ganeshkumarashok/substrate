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
	"errors"
	"math"
	"testing"
	"time"
)

// newTestTable returns a sessionTable with a controllable clock and small
// limits, for deterministic tests that do not sleep.
func newTestTable(now *time.Time) *sessionTable {
	return &sessionTable{
		byID:             map[string]*session{},
		now:              func() time.Time { return *now },
		idleTimeout:      time.Minute,
		deleteGrace:      30 * time.Second,
		byteBudget:       1024,
		concurrency:      2,
		maxSessions:      2,
		maxInFlight:      3,
		maxInFlightBytes: 4096,
	}
}

func openTestSession(t *testing.T, tbl *sessionTable, objects map[string]string) (id string, capability []byte) {
	t.Helper()
	id, capability, err := tbl.openSession("bucket", objects, &transfer{}, 15*time.Minute, "team-a", "actors/uid1", "snap1", unknownObjectBytes)
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	return id, capability
}

func TestAcquireReadUnknownSession(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	if _, _, err := tbl.acquireRead("nope", []byte("whatever"), "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead(unknown session) = %v, want errSessionNotFound", err)
	}
}

func TestAcquireReadCapabilityMismatch(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})
	if _, _, err := tbl.acquireRead(id, []byte("wrong capability"), "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead(wrong capability) = %v, want errSessionNotFound (same as unknown session)", err)
	}
	// The session must still be usable with the right capability: a wrong
	// guess must not have torn it down.
	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
		t.Errorf("acquireRead after a wrong guess = %v, want success with the real capability", err)
	} else {
		release(true)
	}
}

func TestAcquireReadObjectNotInSession(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})
	if _, _, err := tbl.acquireRead(id, capability, "b.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead(object outside session) = %v, want errSessionNotFound", err)
	}
}

func TestAcquireReadExpiry(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
		t.Fatalf("acquireRead before expiry: %v", err)
	} else {
		release(true)
	}

	now = now.Add(16 * time.Minute) // past the 15-minute TTL
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead(expired session) = %v, want errSessionNotFound", err)
	}
	tbl.mu.Lock()
	_, stillThere := tbl.byID[id]
	tbl.mu.Unlock()
	if stillThere {
		t.Error("an expired session must be removed by the acquireRead that discovers it")
	}
}

func TestAcquireReadIdleClose(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // idleTimeout: 1 minute
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
		t.Fatalf("acquireRead at open: %v", err)
	} else {
		release(true)
	}

	now = now.Add(2 * time.Minute) // past the idle timeout, well short of the TTL
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead(idled-out session) = %v, want errSessionNotFound", err)
	}
}

func TestAcquireReadRefreshesIdleDeadline(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	// A read every 50s, under the 1-minute idle timeout, must keep the
	// session alive past where it would have idled out without reads.
	for i := 0; i < 3; i++ {
		now = now.Add(50 * time.Second)
		if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
			t.Fatalf("acquireRead #%d = %v, want success (idle deadline should have been refreshed)", i, err)
		} else {
			release(true)
		}
	}
}

func TestAcquireReadBudgetExhaustion(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // byteBudget: 1024
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1000); err != nil {
		t.Fatalf("acquireRead(1000 of 1024) = %v", err)
	} else {
		release(true)
	}
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 100); !errors.Is(err, errSessionBudget) {
		t.Errorf("acquireRead(100 more, over budget) = %v, want errSessionBudget", err)
	}
	// Exactly the remaining budget must still work.
	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 24); err != nil {
		t.Errorf("acquireRead(exactly the remaining budget) = %v, want success", err)
	} else {
		release(true)
	}
}

func TestAcquireReadFailedReadRefundsBudgetAndSkipsIdleRefresh(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // byteBudget: 1024, idleTimeout: 1m
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	now = now.Add(40 * time.Second)
	_, release, err := tbl.acquireRead(id, capability, "a.zstd", 1000)
	if err != nil {
		t.Fatalf("acquireRead: %v", err)
	}
	// While reserved, another 100 bytes exceeds budget.
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 100); !errors.Is(err, errSessionBudget) {
		t.Errorf("concurrent acquireRead over reserved+served = %v, want errSessionBudget", err)
	}
	// Failure refunds the 1000-byte reservation and does not refresh idleDeadline.
	release(false)
	if _, r2, err := tbl.acquireRead(id, capability, "a.zstd", 1000); err != nil {
		t.Fatalf("acquireRead after failed-read refund = %v, want success", err)
	} else {
		r2(false)
	}
	// Advancing another 25s crosses the original 60s idle deadline (40+25=65s).
	now = now.Add(25 * time.Second)
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead after unrefreshed idle deadline = %v, want errSessionNotFound", err)
	}
}

func TestAcquireReadGlobalInFlightByteCap(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	tbl.byteBudget = 10000
	tbl.maxInFlightBytes = 1500
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	_, r1, err := tbl.acquireRead(id, capability, "a.zstd", 1000)
	if err != nil {
		t.Fatalf("acquireRead #1: %v", err)
	}
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 600); !errors.Is(err, errSessionOverload) {
		t.Errorf("acquireRead over global in-flight byte cap = %v, want errSessionOverload", err)
	}
	r1(true)
	if _, r2, err := tbl.acquireRead(id, capability, "a.zstd", 600); err != nil {
		t.Errorf("acquireRead after byte release = %v, want success", err)
	} else {
		r2(true)
	}
}

func TestAcquireReadConcurrencyCapPerSession(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // concurrency: 2, maxInFlight: 3
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k/a.zstd"})

	_, release1, err := tbl.acquireRead(id, capability, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead #1: %v", err)
	}
	_, release2, err := tbl.acquireRead(id, capability, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead #2: %v", err)
	}
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 1); !errors.Is(err, errSessionOverload) {
		t.Errorf("acquireRead #3 (over the session's concurrency cap of 2) = %v, want errSessionOverload", err)
	}
	release1(true)
	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
		t.Errorf("acquireRead after a release = %v, want success", err)
	} else {
		release(true)
	}
	release2(true)
}

func TestAcquireReadConcurrencyCapGlobal(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // maxInFlight: 3, maxSessions: 2, per-session concurrency: 2
	id1, cap1 := openTestSession(t, tbl, map[string]string{"a.zstd": "k1/a.zstd"})
	id2, cap2 := openTestSession(t, tbl, map[string]string{"a.zstd": "k2/a.zstd"})

	_, r1, err := tbl.acquireRead(id1, cap1, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead id1 #1: %v", err)
	}
	_, r2, err := tbl.acquireRead(id1, cap1, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead id1 #2: %v", err)
	}
	_, r3, err := tbl.acquireRead(id2, cap2, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead id2 #1: %v", err)
	}
	// Global in-flight is now 3 of 3; id2 still has a per-session slot free
	// (1 of 2), so this must be refused by the global cap, not the session's.
	if _, _, err := tbl.acquireRead(id2, cap2, "a.zstd", 1); !errors.Is(err, errSessionOverload) {
		t.Errorf("acquireRead over the global in-flight cap = %v, want errSessionOverload", err)
	}
	r1(true)
	r2(true)
	r3(true)
}

func TestOpenSessionGlobalCap(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // maxSessions: 2
	if _, _, err := tbl.openSession("b", map[string]string{"a.zstd": "k"}, &transfer{}, time.Minute, "a", "o", "n", unknownObjectBytes); err != nil {
		t.Fatalf("openSession #1: %v", err)
	}
	if _, _, err := tbl.openSession("b", map[string]string{"a.zstd": "k"}, &transfer{}, time.Minute, "a", "o", "n", unknownObjectBytes); err != nil {
		t.Fatalf("openSession #2: %v", err)
	}
	if _, _, err := tbl.openSession("b", map[string]string{"a.zstd": "k"}, &transfer{}, time.Minute, "a", "o", "n", unknownObjectBytes); !errors.Is(err, errTooManySessions) {
		t.Errorf("openSession #3 (over maxSessions=2) = %v, want errTooManySessions", err)
	}
}

func TestOpenSessionReapsExpiredSessionsForRoom(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // maxSessions: 2
	id1, _ := openTestSession(t, tbl, map[string]string{"a.zstd": "k"})
	_, _ = openTestSession(t, tbl, map[string]string{"a.zstd": "k"})

	now = now.Add(20 * time.Minute) // past id1's and id2's TTL (15 min)
	if _, _, err := tbl.openSession("b", map[string]string{"a.zstd": "k"}, &transfer{}, time.Minute, "a", "o", "n", unknownObjectBytes); err != nil {
		t.Fatalf("openSession after both earlier sessions expired = %v, want the reap to make room", err)
	}
	tbl.mu.Lock()
	_, stillThere := tbl.byID[id1]
	tbl.mu.Unlock()
	if stillThere {
		t.Error("openSession's reap should have dropped the expired first session")
	}
}

func TestCloseByIDIsIdempotentAndRevokesImmediately(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k"})

	// An already-admitted read stays valid while draining, but closeByID
	// immediately refuses any new reads (SEC-4: atelet revocation).
	_, releaseInFlight, err := tbl.acquireRead(id, capability, "a.zstd", 1)
	if err != nil {
		t.Fatalf("acquireRead before closeByID: %v", err)
	}
	tbl.closeByID(id)
	if _, _, err := tbl.acquireRead(id, capability, "a.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("acquireRead after closeByID = %v, want errSessionNotFound", err)
	}
	releaseInFlight(true)

	tbl.mu.Lock()
	_, stillThere := tbl.byID[id]
	tbl.mu.Unlock()
	if stillThere {
		t.Error("revoked session should be deleted once its last in-flight read finishes")
	}

	tbl.closeByID(id)          // already gone
	tbl.closeByID("never-was") // never existed
}

func TestCloseWithCapabilityRequiresAMatch(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k"})

	if tbl.closeWithCapability(id, []byte("wrong")) {
		t.Error("closeWithCapability(wrong capability) = true, want false")
	}
	if _, release, err := tbl.acquireRead(id, capability, "a.zstd", 1); err != nil {
		t.Errorf("session closed by a wrong capability attempt: acquireRead = %v", err)
	} else {
		release(true)
		tbl.closeByID(id)
	}

	id2, capability2 := openTestSession(t, tbl, map[string]string{"a.zstd": "k"})
	if !tbl.closeWithCapability(id2, capability2) {
		t.Error("closeWithCapability(right capability) = false, want true")
	}
	if tbl.closeWithCapability(id2, capability2) {
		t.Error("closeWithCapability on an already-closed session = true, want false (uniform refusal)")
	}
	// HTTP DELETE keeps its grace window for racing reads, even though a second close is refused.
	if _, release, err := tbl.acquireRead(id2, capability2, "a.zstd", 1); err != nil {
		t.Errorf("acquireRead within the post-DELETE grace period = %v, want success", err)
	} else {
		release(true)
	}
}

// TestCloseDoesNotExtendAnAlreadyShorterIdleDeadline covers closeLocked's
// "never lengthens" property directly: closing a session via DELETE that was
// already due to idle out sooner than a fresh grace window leaves its deadline
// alone.
func TestCloseDoesNotExtendAnAlreadyShorterIdleDeadline(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // idleTimeout: 1 minute, deleteGrace: 30s
	opened := now
	id, capability := openTestSession(t, tbl, map[string]string{"a.zstd": "k"})
	wantDeadline := opened.Add(tbl.idleTimeout)

	// Close only 10s before the session would have idled out on its own: the
	// normal idle deadline is already sooner than a fresh 30s grace window.
	now = opened.Add(tbl.idleTimeout - 10*time.Second)
	if !tbl.closeWithCapability(id, capability) {
		t.Fatal("closeWithCapability = false, want true")
	}

	tbl.mu.Lock()
	got := tbl.byID[id].idleDeadline
	tbl.mu.Unlock()
	if !got.Equal(wantDeadline) {
		t.Errorf("idleDeadline after closeWithCapability = %v, want the original %v (unextended by the grace window)", got, wantDeadline)
	}
}

func TestValidCapabilityConstantTimeShapes(t *testing.T) {
	hash := [32]byte{1, 2, 3}
	for _, presented := range [][]byte{nil, {}, []byte("short"), make([]byte, 1000)} {
		if validCapability(hash, presented) {
			t.Errorf("validCapability matched an arbitrary presented value of length %d", len(presented))
		}
	}
}

// TestSizedByteBudget covers sizedByteBudget's arithmetic directly: the
// 3x-known-sum computation, and every way it must fall back to the table's
// flat default instead (spec 3.2: "byte budget (default 3 x Σ object sizes
// once known, else 64 GiB)").
func TestSizedByteBudget(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now) // byteBudget (flat default): 1024
	for _, tc := range []struct {
		name             string
		knownObjectBytes int64
		want             int64
	}{
		{"unknown sentinel", unknownObjectBytes, tbl.byteBudget},
		{"known positive", 100, 300},
		{"known zero falls back", 0, tbl.byteBudget},
		{"known negative (not the sentinel) falls back", -5, tbl.byteBudget},
		{"overflow falls back", math.MaxInt64, tbl.byteBudget},
		{"just under the overflow boundary does not fall back", math.MaxInt64 / byteBudgetMultiple, (math.MaxInt64 / byteBudgetMultiple) * byteBudgetMultiple},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tbl.sizedByteBudget(tc.knownObjectBytes); got != tc.want {
				t.Errorf("sizedByteBudget(%d) = %d, want %d", tc.knownObjectBytes, got, tc.want)
			}
		})
	}
}

// TestOpenSessionUsesSizedByteBudget checks that openSession actually wires
// knownObjectBytes through to the stored session's byteBudget, rather than
// sizedByteBudget being correct but unused.
func TestOpenSessionUsesSizedByteBudget(t *testing.T) {
	now := time.Now()
	tbl := newTestTable(&now)
	id, _, err := tbl.openSession("b", map[string]string{"a.zstd": "k"}, &transfer{}, time.Minute, "a", "o", "n", 100)
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	tbl.mu.Lock()
	got := tbl.byID[id].byteBudget
	tbl.mu.Unlock()
	if want := int64(byteBudgetMultiple) * 100; got != want {
		t.Errorf("session byteBudget = %d, want %d", got, want)
	}
}
