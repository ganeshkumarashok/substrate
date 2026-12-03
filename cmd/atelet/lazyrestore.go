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
	"log/slog"
	"sync"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/pluginsocket"
	"go.ate.dev/substrate/internal/proto/ateworkerpb"
	"go.ate.dev/substrate/pkg/sandboxclass"
	"k8s.io/utils/lru"
)

// lazyRestoreFileName is the only checkpoint file a lazy restore serves
// remotely today (spec sections 1, 4 and 5): only pages.img is indexed on
// upload, so it is the only key ateworker-gvisor and ate-checkpointgofer
// know how to fetch lazily.
const lazyRestoreFileName = "pages.img"

// lazyReadSessionObjects names the two objects a lazy restore's read session
// covers for pages.img: the same sparse-zstd data object the non-lazy path
// already downloads in full, plus its random-access index. These must match
// the names the object-store plugin actually wrote them under (spec section
// 1; see internal/objectstoreplugin's uri.ObjectURI(fileName + ".zstd")).
var lazyReadSessionObjects = []string{lazyRestoreFileName + ".zstd", lazyRestoreFileName + ".zidx"}

// lazyRestoreFailedCapacity bounds the lazy-restore-failed set (spec section
// 5): a restore whose snapshot UUID is in the set falls back to a full
// restore instead of trying the lazy path again immediately.
const lazyRestoreFailedCapacity = 1024

// lazyRestoreFailedTTL is how long a snapshot UUID stays in the lazy-failed
// set after a lazy RestoreWorkload failure, so a transient worker hiccup
// does not pin a snapshot to full restores forever.
const lazyRestoreFailedTTL = time.Hour

// lazyFailedSet tracks snapshot UUIDs whose lazy restore recently failed on
// this node (graceful degradation, spec section 5): the control plane's
// retried restore then restores fully instead of trying the same lazy path
// again right away. It is bounded (an LRU) so a long-lived node cannot grow
// this without limit, and entries expire after lazyRestoreFailedTTL so a
// snapshot gets another chance at lazy restore once the trouble (often a
// worker or plugin blip) has had time to pass. The zero value is not ready
// to use; see newLazyFailedSet.
type lazyFailedSet struct {
	mu    sync.Mutex
	cache *lru.Cache
	// now is time.Now, overridden in tests.
	now func() time.Time
}

func newLazyFailedSet() *lazyFailedSet {
	return &lazyFailedSet{cache: lru.New(lazyRestoreFailedCapacity), now: time.Now}
}

// mark records that a lazy restore of snapshotUUID just failed.
func (s *lazyFailedSet) mark(snapshotUUID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache.Add(snapshotUUID, s.now())
}

// contains reports whether snapshotUUID's lazy restore failed recently
// enough that a restore should not try the lazy path again. An expired entry
// is treated as absent, and forgotten, so a snapshot that has not failed in
// over lazyRestoreFailedTTL gets another chance at lazy restore.
func (s *lazyFailedSet) contains(snapshotUUID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.cache.Get(snapshotUUID)
	if !ok {
		return false
	}
	failedAt, _ := v.(time.Time)
	if s.now().Sub(failedAt) > lazyRestoreFailedTTL {
		s.cache.Remove(snapshotUUID)
		return false
	}
	return true
}

// lazyRestoreEligible reports whether a restore may try the lazy path, per
// spec section 5: the flag is on, the restore is not from a preserved local
// snapshot (which already has pages.img on disk), the runtime restoring it
// is gVisor (the only runtime with an ate-checkpointgofer sidecar), the
// manifest recorded an index digest for pages.img, and this snapshot's lazy
// restore has not failed recently on this node.
func (s *Atelet) lazyRestoreEligible(directLocal bool, runtimeClass string, rec *sandboxAssetsRecord, snapshotUUID string) bool {
	return s.lazyRestore &&
		!directLocal &&
		runtimeClass == sandboxclass.GVisor &&
		rec.LazyIndexes[lazyRestoreFileName] != "" &&
		!s.lazyFailed.contains(snapshotUUID)
}

// openLazyReadSession asks the object-store plugin to authorize a lazy
// restore's random-access reads of pages.img and returns the LazyRestore the
// worker needs in order to reach it, built from the plugin's response and
// indexSHA256 (the manifest's recorded index digest for pages.img - never
// trusted from anywhere else, S3). Its error is a gRPC status with no
// message (pluginCallError), so a caller can check
// status.Code(err) == codes.Unimplemented to detect a plugin that does not
// support lazy restore and fall back to a full download (spec section 5).
// On success, the caller must CloseReadSession on any later failure (S1,
// S7); see closeLazyReadSession.
func (s *Atelet) openLazyReadSession(ctx context.Context, actor actorRef, snapshotURI string, ttl time.Duration, indexSHA256Hex string) (*ateworkerpb.LazyRestore, error) {
	jwt, err := s.workerActorJWT(ctx, actor)
	if err != nil {
		return nil, pluginsocket.CallError(err)
	}
	resp, err := s.objectStorePlugin.OpenReadSession(ctx, &objectstore.OpenReadSessionRequest{
		SnapshotUri: snapshotURI,
		Objects:     lazyReadSessionObjects,
		ActorJwt:    jwt,
		TtlSeconds:  int64(ttl.Seconds()),
	})
	if err != nil {
		return nil, pluginCallError("open read session for", snapshotURI, err)
	}
	return &ateworkerpb.LazyRestore{
		SessionId:        resp.GetSessionId(),
		Capability:       resp.GetCapability(),
		SocketPath:       resp.GetSocketPath(),
		ServerCertSha256: resp.GetServerCertSha256(),
		Files: map[string]*ateworkerpb.LazyFile{
			lazyRestoreFileName: {
				DataObject:  lazyRestoreFileName + ".zstd",
				IndexObject: lazyRestoreFileName + ".zidx",
				IndexSha256: indexSHA256Hex,
			},
		},
	}, nil
}

// closeLazyReadSession ends a lazy restore's read session, best-effort: a
// failure here only wastes the plugin's resources until the session's own
// TTL elapses, never the restore itself, so it is logged rather than
// returned. Closing an unknown or already-closed session succeeds, so this
// is safe to call exactly once per session that openLazyReadSession opened,
// from whichever failure path runs first.
func (s *Atelet) closeLazyReadSession(ctx context.Context, sessionID string) {
	if sessionID == "" {
		return
	}
	if _, err := s.objectStorePlugin.CloseReadSession(ctx, &objectstore.CloseReadSessionRequest{SessionId: sessionID}); err != nil {
		slog.WarnContext(ctx, "failed to close lazy restore read session", slog.String("session_id", sessionID), slog.Any("err", err))
	}
}

// withoutFile returns files with name removed, preserving order. Used to
// drop pages.img from the set atelet downloads up front on a lazy restore:
// every other file keeps today's cache rules (spec section 5).
func withoutFile(files []string, name string) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		if f != name {
			out = append(out, f)
		}
	}
	return out
}
