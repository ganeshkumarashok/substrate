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
	"fmt"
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
// actorauthz.Authorize). No object is actually read here: the forced op is a
// no-op whose only purpose is to make tr.do perform that exchange.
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

	tr := p.begin(req.GetActorJwt())
	if err := tr.do(ctx, func(objectstorage.ObjectStorage, *objectstorage.Uploader) error { return nil }); err != nil {
		return nil, toStatus(err)
	}

	bucket, keys, err := resolveObjectKeys(uri, objects)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	ttl := clampTTL(req.GetTtlSeconds())
	id, capability, err := p.sessions.openSession(bucket, keys, tr, ttl, uri.Atespace(), uri.Owner().String(), uri.Name())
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

// CloseReadSession ends a session before its TTL. Closing an unknown or
// already-closed session succeeds: it runs over this plugin's own node
// socket, which only atelet reaches, so no capability is required here (the
// read server's DELETE route, reachable by any worker pod, does require one).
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
