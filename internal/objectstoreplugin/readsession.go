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
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/pkg/objectstorage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// OpenReadSession authorizes a lazy restore's random-access reads of a
// snapshot's data objects and returns a capability for them, good on the read
// server (readserver.go) this plugin runs if WithReadServer configured one.
//
// Authorization is exactly FetchSnapshot's: it validates the request the same
// way (resources.ValidateSnapshotFileNames, plus the .zstd/.zidx suffix every
// read object must have) and runs the actor JWT through the same credentials
// path (p.begin, tr.do), which is where the real check happens — the
// exchange's verifier and actorauthz.Authorizer refuse an actor's own token,
// so actor code can never obtain a session for its own snapshot (see
// actorauthz.Authorize). That alone proves only the JWT's shape, not that
// snapshot_uri is one the actor may read: FetchSnapshot's authorization is
// real because tr.do wraps a genuine per-object fetch against snapshot_uri,
// so a request outside the actor's downscoped credential is refused by
// storage itself, synchronously, as part of the RPC (grants are enforced by
// the backend-issued credential, not re-derived locally — see
// actorscope.FromActor and exchangeclient.Source.Client). The forced op here
// does the same thing with the cheapest possible real request: a 1-byte
// range read of the first requested object (probeReadAccess), through the
// exact mechanism (rangeGetter) every later read on this session uses. A
// snapshot_uri the actor's credential does not cover is refused here with
// PermissionDenied, the same as a real FetchSnapshot of it, instead of
// silently opening a session that no read on the read server could ever use —
// and that would otherwise sit in the plugin's global, un-partitioned session
// table for up to its full TTL (S6).
func (p *NodePlugin) OpenReadSession(ctx context.Context, req *objectstore.OpenReadSessionRequest) (*objectstore.OpenReadSessionResponse, error) {
	if p.readSocketPath == "" {
		return nil, status.Error(codes.Unimplemented, "this plugin does not serve lazy-restore read sessions (--read-socket is not set)")
	}
	uri, err := resources.ParseSnapshotURI(req.GetSnapshotUri())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	objects := req.GetObjects()
	if len(objects) == 0 {
		return nil, status.Error(codes.InvalidArgument, "no objects requested")
	}
	if err := validateReadObjects(objects); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	bucket, keys, err := resolveObjectKeys(uri, objects)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	tr := p.begin(req.GetActorJwt())
	probeKey := keys[objects[0]]
	var totalBytes int64
	var totalKnown bool
	if err := tr.do(ctx, func(client objectstorage.ObjectStorage, _ *objectstorage.Uploader) error {
		size, known, err := probeReadAccess(ctx, client, bucket, probeKey)
		totalBytes, totalKnown = size, known
		return err
	}); err != nil {
		return nil, toStatus(err)
	}
	knownObjectBytes := int64(unknownObjectBytes)
	if sum, ok := sumRemainingObjectSizes(ctx, tr, bucket, keys, objects[1:], totalBytes, totalKnown); ok {
		knownObjectBytes = sum
	}

	ttl := clampTTL(req.GetTtlSeconds())
	id, capability, err := p.sessions.openSession(bucket, keys, tr, ttl, uri.Atespace(), uri.Owner().String(), uri.Name(), knownObjectBytes)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	}
	slog.InfoContext(ctx, "Opened lazy-restore read session",
		slog.String("session", id), slog.String("atespace", uri.Atespace()),
		slog.String("owner", uri.Owner().String()), slog.String("snapshot", uri.Name()),
		slog.Int("objects", len(objects)), slog.Duration("ttl", ttl))

	certSHA256 := make([]byte, len(p.readServerCertSHA256))
	copy(certSHA256, p.readServerCertSHA256[:])
	return &objectstore.OpenReadSessionResponse{
		SessionId:        id,
		Capability:       capability,
		SocketPath:       p.readSocketPath,
		ServerCertSha256: certSHA256,
	}, nil
}

// CloseReadSession marks a session for closure before its TTL, after a short
// grace period (spec 3.2: "idle timeout 60 s after DELETE") so a read already
// in flight on the read server is not refused (sessionTable.closeLocked).
// Closing an unknown or already-closed session succeeds: it runs over this
// plugin's own node socket, which only atelet reaches, so no capability is
// required here (the read server's DELETE route, reachable by any worker pod,
// does require one).
func (p *NodePlugin) CloseReadSession(ctx context.Context, req *objectstore.CloseReadSessionRequest) (*objectstore.CloseReadSessionResponse, error) {
	if id := req.GetSessionId(); id != "" {
		p.sessions.closeByID(id)
		slog.InfoContext(ctx, "Closed lazy-restore read session", slog.String("session", id))
	}
	return &objectstore.CloseReadSessionResponse{}, nil
}

// RunSessionSweeper periodically drops read sessions that are closed, expired
// or idled out and have no read in flight, until ctx ends. openSession and
// acquireRead already reclaim the one row they each look at, so sessions stay
// bounded even without this; it exists so a long-lived plugin with lazy
// restore enabled does not hold expired rows (and their memory) indefinitely
// when nothing opens a new session to trigger that opportunistic reap. Safe
// to run at most once per plugin; cmd/objectstore-plugin starts it only when
// --read-socket is set.
func (p *NodePlugin) RunSessionSweeper(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.sessions.reap()
		}
	}
}

// validateReadObjects requires every name to be a valid snapshot file name
// (resources.ValidateSnapshotFileNames) ending in ".zstd" or ".zidx": the only
// kinds of object the read server ever serves.
func validateReadObjects(objects []string) error {
	if err := resources.ValidateSnapshotFileNames(objects); err != nil {
		return err
	}
	for _, name := range objects {
		if !strings.HasSuffix(name, ".zstd") && !strings.HasSuffix(name, ".zidx") {
			return fmt.Errorf("object %q must end in .zstd or .zidx", name)
		}
	}
	return nil
}

// clampTTL turns a requested ttl_seconds into a duration: zero or negative
// takes the default, and anything past the maximum is clamped to it (spec:
// default 15 min, max 30 min), rather than refused, so a caller that simply
// asks for "as long as possible" need not know the exact maximum.
func clampTTL(seconds int64) time.Duration {
	maxSeconds := int64(maxSessionTTL / time.Second)
	switch {
	case seconds <= 0:
		return defaultSessionTTL
	case seconds >= maxSeconds:
		return maxSessionTTL
	default:
		return time.Duration(seconds) * time.Second
	}
}

// resolveObjectKeys addresses every object within uri's snapshot and returns
// the bucket they share (a SnapshotURI's objects are always one bucket) and a
// name-to-key map for the session table.
func resolveObjectKeys(uri resources.SnapshotURI, objects []string) (bucket string, keys map[string]string, err error) {
	keys = make(map[string]string, len(objects))
	for _, name := range objects {
		objectURI, err := uri.ObjectURI(name)
		if err != nil {
			return "", nil, fmt.Errorf("while addressing %s: %w", name, err)
		}
		b, key, err := splitObjectURI(objectURI)
		if err != nil {
			return "", nil, err
		}
		if bucket == "" {
			bucket = b
		} else if bucket != b {
			return "", nil, fmt.Errorf("objects span more than one bucket (%s and %s)", bucket, b)
		}
		keys[name] = key
	}
	return bucket, keys, nil
}

// probeReadAccess issues the smallest possible real read against one object
// through client: a 1-byte range at offset 0, via the same rangeGetter every
// later read on this session uses (readserver.go's fetchRange). It exists
// only to make the backend's real authorization decision surface here,
// synchronously: a client scoped to prefixes that do not cover object answers
// with a permission error exactly as a real fetch would (S6, S7). A backend
// that does not implement rangeGetter at all fails the session the same way
// a real read on it later would, instead of succeeding now and failing every
// read later.
//
// The same request also reports object's total size, at no extra cost, when
// the backend's range response carries it (objectstorage.SizeReporter — S3's
// Content-Range header, GCS's reader Attrs): OpenReadSession uses this to
// size the session's byte budget tightly (session.go's sizedByteBudget)
// instead of always falling back to the flat default. size and sizeKnown are
// only meaningful when err is nil.
func probeReadAccess(ctx context.Context, client objectstorage.ObjectStorage, bucket, object string) (size int64, sizeKnown bool, err error) {
	rg, ok := client.(rangeGetter)
	if !ok {
		return 0, false, errBackendUnsupported
	}
	rc, err := rg.GetObjectRange(ctx, bucket, object, 0, 1)
	if err != nil {
		return 0, false, err
	}
	defer rc.Close()
	var b [1]byte
	if _, err := io.ReadFull(rc, b[:]); err != nil && !errors.Is(err, io.EOF) {
		return 0, false, fmt.Errorf("while probing read access to %s/%s: %w", bucket, object, err)
	}
	if sr, ok := rc.(objectstorage.SizeReporter); ok {
		if n, ok := sr.ObjectSize(); ok {
			return n, true, nil
		}
	}
	return 0, false, nil
}

// sumRemainingObjectSizes extends firstSize/firstKnown — what OpenReadSession
// already learned about objects[0] from authorizing it (probeReadAccess) —
// across the rest of the session's objects (objects[1:] in the caller; named
// rest here), so the per-session byte budget can be the tight, size-derived
// one (spec 3.2: "3 x Σ object sizes once known") rather than always the flat
// fallback. It reports (sum, true) only if every object's size was learned
// and the running sum never overflowed int64; otherwise (whatever sum reached,
// false), which session.go's sizedByteBudget treats identically to "unknown"
// regardless of how far the sum got.
//
// Unlike the first object's probe, a problem probing any of these — the
// object does not exist yet, this particular response did not carry a size,
// a transient backend error — is not fatal to OpenReadSession: it only costs
// the tighter budget, not the session. That keeps OpenReadSession's
// authorization contract exactly what it was before this change (checked
// against the first requested object only; see probeReadAccess's doc
// comment), while still getting the tighter budget in the only case a real
// lazy restore is ever in: the manifest that named this index was written
// only once every one of its objects (pages.img.zstd, pages.img.zidx)
// already existed, so every probe here succeeds in production.
func sumRemainingObjectSizes(ctx context.Context, tr *transfer, bucket string, keys map[string]string, rest []string, firstSize int64, firstKnown bool) (sum int64, ok bool) {
	if !firstKnown {
		return 0, false
	}
	sum = firstSize
	for _, name := range rest {
		key := keys[name]
		var size int64
		var known bool
		err := tr.do(ctx, func(client objectstorage.ObjectStorage, _ *objectstorage.Uploader) error {
			s, k, perr := probeReadAccess(ctx, client, bucket, key)
			size, known = s, k
			return perr
		})
		if err != nil || !known {
			return 0, false
		}
		next, overflowed := addSizesChecked(sum, size)
		if overflowed {
			return 0, false
		}
		sum = next
	}
	return sum, true
}

// addSizesChecked adds two non-negative sizes, reporting overflow instead of
// wrapping, so a backend that somehow reports an adversarial size cannot turn
// the session's byte budget into something smaller (or negative) than
// intended via integer wraparound.
func addSizesChecked(a, b int64) (sum int64, overflowed bool) {
	if a < 0 || b < 0 {
		return 0, true
	}
	s := a + b
	if s < a {
		return 0, true
	}
	return s, false
}

// splitObjectURI splits a <scheme>://<bucket>/<object> URI, as resources
// addresses snapshot objects, into the bucket and object key a RangeGetter
// takes. It does not validate scheme: the plugin already addresses this
// snapshot with its own backend's scheme, so the URI it built always matches.
func splitObjectURI(uri string) (bucket, key string, err error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", "", fmt.Errorf("invalid object URI %q: %w", uri, err)
	}
	key = strings.TrimPrefix(u.Path, "/")
	if u.Host == "" || key == "" {
		return "", "", fmt.Errorf("object URI %q must name a bucket and an object", uri)
	}
	return u.Host, key, nil
}
