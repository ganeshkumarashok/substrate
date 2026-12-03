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
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/googleapi"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/pkg/objectstorage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newReadSessionPlugin returns a NodePlugin with a read server "enabled"
// (OpenReadSession does not refuse with Unimplemented) but with a placeholder
// socket path: these tests exercise OpenReadSession/CloseReadSession's
// authorization and bookkeeping, not the HTTP read server, which has its own
// tests in readserver_test.go.
func newReadSessionPlugin(t *testing.T, creds Credentials, root string) *NodePlugin {
	t.Helper()
	p, err := NewNodePlugin(backendOf(creds), root, objectstorage.DefaultUploadMemory, WithCredentials(creds), WithReadServer("/tmp/placeholder.sock", [32]byte{1, 2, 3}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// backendOf extracts fakeCredentials' backend, so NewNodePlugin's ambient
// client (ignored once WithCredentials is set) has something non-nil to hold.
func backendOf(creds Credentials) *memObjects {
	if fc, ok := creds.(*fakeCredentials); ok {
		return fc.backend
	}
	return newMemObjects()
}

// putSnapshotObject stores a small payload at the object name resolves to
// under rawURI, so a test backend has something real for OpenReadSession's
// authorization probe (probeReadAccess) to find: without this, OpenReadSession
// now fails the same way FetchSnapshot would for a file that does not exist.
func putSnapshotObject(t *testing.T, backend *memObjects, rawURI, name string) {
	t.Helper()
	uri, err := resources.ParseSnapshotURI(rawURI)
	if err != nil {
		t.Fatalf("ParseSnapshotURI(%q): %v", rawURI, err)
	}
	bucket, keys, err := resolveObjectKeys(uri, []string{name})
	if err != nil {
		t.Fatalf("resolveObjectKeys(%q, %q): %v", rawURI, name, err)
	}
	if err := backend.PutObject(context.Background(), bucket, keys[name], strings.NewReader("lazy-restore test payload")); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
}

// scopedObjects wraps a backend and answers 403 to a GetObjectRange on any
// object outside allowedPrefix, modeling a GCS/S3 token downscoped to the
// actor's own prefix (design doc §7.2: "GCS tokens are downscoped to exactly
// these prefixes"). This is the one call OpenReadSession's authorization
// probe makes (probeReadAccess), and the exact mechanism FetchSnapshot's own
// real download relies on for its authorization.
type scopedObjects struct {
	*memObjects
	allowedPrefix string
}

func (s *scopedObjects) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	if !strings.HasPrefix(object, s.allowedPrefix) {
		return nil, &googleapi.Error{Code: http.StatusForbidden, Message: "forbidden: outside the actor's granted prefix"}
	}
	return s.memObjects.GetObjectRange(ctx, bucket, object, off, n)
}

// scopedCredentials hands out a client scoped to one actor's own prefix,
// regardless of which snapshot_uri a request names: this is what the real
// exchange and GCS downscoping do (the actor's JWT determines the grants,
// derived by actorscope.FromActor, never the request's snapshot_uri), so a
// request for a snapshot_uri outside that prefix must be refused the same
// way a real downscoped token would be.
type scopedCredentials struct {
	backend       *memObjects
	allowedPrefix string
}

func (c *scopedCredentials) Client(context.Context, string, bool) (objectstorage.ObjectStorage, error) {
	return &scopedObjects{memObjects: c.backend, allowedPrefix: c.allowedPrefix}, nil
}

func TestOpenReadSessionDisabledWithoutReadServer(t *testing.T) {
	p, err := NewNodePlugin(newMemObjects(), t.TempDir(), objectstorage.DefaultUploadMemory)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("OpenReadSession without --read-socket = %v, want Unimplemented", err)
	}
}

func TestOpenReadSessionAuthorizesLikeFetchSnapshot(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	putSnapshotObject(t, creds.backend, testURI, "pages.img.zstd")

	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd", "pages.img.zidx"}, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession = %v", err)
	}
	if resp.GetSessionId() == "" || len(resp.GetCapability()) != capabilityBytes {
		t.Fatalf("OpenReadSession response = %+v, want a session id and a %d-byte capability", resp, capabilityBytes)
	}
	if resp.GetSocketPath() != "/tmp/placeholder.sock" {
		t.Errorf("OpenReadSession socket_path = %q, want the configured read socket", resp.GetSocketPath())
	}
	if len(resp.GetServerCertSha256()) != 32 {
		t.Errorf("OpenReadSession server_cert_sha256 has %d bytes, want 32", len(resp.GetServerCertSha256()))
	}
	// Exactly the FetchSnapshot authorization path: one plain credential call.
	if forces := creds.calls(); len(forces) != 1 || forces[0] {
		t.Errorf("credential calls = %v, want exactly one, not forced", forces)
	}
	// memObjects' GetObjectRange never reports a size (it is a plain
	// io.NopCloser, not a SizeReporter), and "pages.img.zidx" was never even
	// put into the backend here: the session must fall back to the flat
	// default budget, not fail to open or use a bogus one.
	if got := sessionByteBudget(t, p, resp.GetSessionId()); got != defaultByteBudget {
		t.Errorf("session byte budget = %d, want the flat default %d (no backend-reported sizes)", got, defaultByteBudget)
	}
}

// sessionByteBudget reads back the byte budget openSession computed for id,
// for tests that check sizedByteBudget's effect end to end through
// OpenReadSession rather than calling sizedByteBudget directly (session_test.go
// covers its arithmetic in isolation).
func sessionByteBudget(t *testing.T, p *NodePlugin, id string) int64 {
	t.Helper()
	p.sessions.mu.Lock()
	defer p.sessions.mu.Unlock()
	s, ok := p.sessions.byID[id]
	if !ok {
		t.Fatalf("session %q not found", id)
	}
	return s.byteBudget
}

// sizedRangeReader wraps a GetObjectRange result to also report a
// (synthetic) total object size via objectstorage.SizeReporter, modeling what
// a real S3/GCS backend's ranged-GET response does (rangeget.go) without
// needing a real Content-Range-speaking server.
type sizedRangeReader struct {
	io.ReadCloser
	size int64
}

func (s sizedRangeReader) ObjectSize() (int64, bool) { return s.size, true }

// sizedObjects wraps a backend and reports a configured size for any object
// named in sizes (keyed by "bucket/object", as resolveObjectKeys resolves
// them), so OpenReadSession's authorization probes also learn real sizes
// for the session's byte budget (session.go's sizedByteBudget), the way a
// real backend's ranged-GET response does at no extra round trip.
type sizedObjects struct {
	*memObjects
	sizes map[string]int64
}

func (s *sizedObjects) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	rc, err := s.memObjects.GetObjectRange(ctx, bucket, object, off, n)
	if err != nil {
		return nil, err
	}
	if size, ok := s.sizes[bucket+"/"+object]; ok {
		return sizedRangeReader{ReadCloser: rc, size: size}, nil
	}
	return rc, nil
}

// sizedCredentials hands out a sizedObjects client regardless of actor_jwt,
// for tests that only exercise the byte-budget sizing path, not
// authorization (covered separately by scopedCredentials/fakeCredentials).
type sizedCredentials struct {
	backend *memObjects
	sizes   map[string]int64
}

func (c *sizedCredentials) Client(context.Context, string, bool) (objectstorage.ObjectStorage, error) {
	return &sizedObjects{memObjects: c.backend, sizes: c.sizes}, nil
}

// TestOpenReadSessionSizesByteBudgetFromBackend is the happy path spec 3.2
// asks for: when every requested object's size is known (from the same
// 1-byte probes OpenReadSession already issues), the session's byte budget
// is 3x their sum, not the flat 64 GiB default.
func TestOpenReadSessionSizesByteBudgetFromBackend(t *testing.T) {
	backend := newMemObjects()
	putSnapshotObject(t, backend, testURI, "pages.img.zstd")
	putSnapshotObject(t, backend, testURI, "pages.img.zidx")

	uri, err := resources.ParseSnapshotURI(testURI)
	if err != nil {
		t.Fatal(err)
	}
	bucket, keys, err := resolveObjectKeys(uri, []string{"pages.img.zstd", "pages.img.zidx"})
	if err != nil {
		t.Fatal(err)
	}
	const zstdSize, zidxSize int64 = 2_000_000_000, 10_000_000
	sizes := map[string]int64{
		bucket + "/" + keys["pages.img.zstd"]: zstdSize,
		bucket + "/" + keys["pages.img.zidx"]: zidxSize,
	}
	creds := &sizedCredentials{backend: backend, sizes: sizes}
	p := newReadSessionPlugin(t, creds, t.TempDir())

	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd", "pages.img.zidx"}, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	want := int64(byteBudgetMultiple) * (zstdSize + zidxSize)
	if got := sessionByteBudget(t, p, resp.GetSessionId()); got != want {
		t.Errorf("session byte budget = %d, want %d (%dx the known object sizes)", got, want, byteBudgetMultiple)
	}
}

// TestOpenReadSessionFallsBackWhenOneObjectSizeIsUnknown checks the partial
// case: the first (authorizing) object reports a size, but a later one does
// not (here, because it was never put into the backend at all — modeling a
// backend that, for whatever reason, could not report this particular
// object's size). The session must still open, with the flat default budget,
// never a budget computed from a partial sum.
func TestOpenReadSessionFallsBackWhenOneObjectSizeIsUnknown(t *testing.T) {
	backend := newMemObjects()
	putSnapshotObject(t, backend, testURI, "pages.img.zstd")
	// pages.img.zidx is deliberately never put.

	uri, err := resources.ParseSnapshotURI(testURI)
	if err != nil {
		t.Fatal(err)
	}
	bucket, keys, err := resolveObjectKeys(uri, []string{"pages.img.zstd"})
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]int64{bucket + "/" + keys["pages.img.zstd"]: 2_000_000_000}
	creds := &sizedCredentials{backend: backend, sizes: sizes}
	p := newReadSessionPlugin(t, creds, t.TempDir())

	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd", "pages.img.zidx"}, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	if got := sessionByteBudget(t, p, resp.GetSessionId()); got != defaultByteBudget {
		t.Errorf("session byte budget = %d, want the flat default %d (one object's size was unknown)", got, defaultByteBudget)
	}
}

func TestOpenReadSessionRefusesAnActorsOwnToken(t *testing.T) {
	// actorauthz.Authorize refuses a worker-for-actor-shaped check by
	// returning PermissionDenied for the actor's own token; fakeCredentials
	// stands in for that refusal via err.
	creds := &fakeCredentials{backend: newMemObjects(), err: status.Error(codes.PermissionDenied, "only a worker-for-actor token may be exchanged")}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "actors-own-jwt",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("OpenReadSession(actor's own token) = %v, want PermissionDenied: actor code must not obtain a read session for its own snapshot", err)
	}
}

func TestOpenReadSessionActorNotOnNode(t *testing.T) {
	for _, code := range []codes.Code{codes.NotFound, codes.Aborted} {
		creds := &fakeCredentials{backend: newMemObjects(), err: status.Error(code, "actor not found")}
		p := newReadSessionPlugin(t, creds, t.TempDir())
		_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
			SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("credential source %v: OpenReadSession = %v, want FailedPrecondition", code, err)
		}
	}
}

func TestOpenReadSessionWrongJWT(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects(), err: status.Error(codes.Unauthenticated, "actor_jwt is not valid")}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "garbage",
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("OpenReadSession(invalid jwt) = %v, want Unauthenticated", err)
	}
}

func TestOpenReadSessionValidatesObjects(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	for _, tc := range []struct {
		name    string
		objects []string
	}{
		{"empty", nil},
		{"wrong suffix", []string{"pages.img"}},
		{"no suffix", []string{"pages.img.zstd", "manifest.json"}},
		{"path escape", []string{"../pages.img.zstd"}},
		{"nested dir not fs or rootfs", []string{"sub/pages.img.zstd"}},
		{"duplicate", []string{"pages.img.zstd", "pages.img.zstd"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
				SnapshotUri: testURI, Objects: tc.objects, ActorJwt: "jwt",
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("OpenReadSession(%v) = %v, want InvalidArgument", tc.objects, err)
			}
		})
	}
}

func TestOpenReadSessionBadSnapshotURI(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: "gs://bucket/not-a-snapshot", Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("OpenReadSession(bad snapshot_uri) = %v, want InvalidArgument", err)
	}
}

func TestClampTTLDefaultAndMax(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int64
		want    time.Duration
	}{
		{"zero takes the default", 0, defaultSessionTTL},
		{"negative takes the default", -5, defaultSessionTTL},
		{"under the max is used as given", 60, 60 * time.Second},
		{"exactly the max", int64(maxSessionTTL / time.Second), maxSessionTTL},
		{"over the max is clamped", int64(maxSessionTTL/time.Second) + 1, maxSessionTTL},
		{"far over the max does not overflow", 1 << 62, maxSessionTTL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampTTL(tc.seconds); got != tc.want {
				t.Errorf("clampTTL(%d) = %v, want %v", tc.seconds, got, tc.want)
			}
		})
	}
}

func TestOpenReadSessionRespectsGlobalSessionCap(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	putSnapshotObject(t, creds.backend, testURI, "pages.img.zstd")
	p.sessions.maxSessions = 1 // keep this test fast; the real cap is covered at the table level

	if _, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	}); err != nil {
		t.Fatalf("OpenReadSession #1: %v", err)
	}
	_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Errorf("OpenReadSession over the session cap = %v, want ResourceExhausted", err)
	}
}

func TestRunSessionSweeperDropsExpiredSessions(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	putSnapshotObject(t, creds.backend, testURI, "pages.img.zstd")
	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt", TtlSeconds: 1,
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	// Force the clock the table already has forward, rather than sleeping a
	// full TTL in the test.
	p.sessions.mu.Lock()
	p.sessions.byID[resp.GetSessionId()].expiry = time.Now().Add(-time.Second)
	p.sessions.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.RunSessionSweeper(ctx, 10*time.Millisecond)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.sessions.mu.Lock()
		_, stillThere := p.sessions.byID[resp.GetSessionId()]
		p.sessions.mu.Unlock()
		if !stillThere {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	p.sessions.mu.Lock()
	_, stillThere := p.sessions.byID[resp.GetSessionId()]
	p.sessions.mu.Unlock()
	if stillThere {
		t.Error("RunSessionSweeper did not drop an expired session within the deadline")
	}
}

func TestCloseReadSessionGrantsAGracePeriodThenCloses(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	putSnapshotObject(t, creds.backend, testURI, "pages.img.zstd")
	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	// A fake clock lets the grace window be crossed without sleeping.
	now := time.Now()
	p.sessions.now = func() time.Time { return now }

	if _, err := p.CloseReadSession(t.Context(), &objectstore.CloseReadSessionRequest{SessionId: resp.GetSessionId()}); err != nil {
		t.Fatalf("CloseReadSession: %v", err)
	}
	// Spec 3.2: "idle timeout 60 s after DELETE" -- a trailing read inside the
	// grace window (e.g. gVisor's async page loader racing
	// ate-checkpointgofer's Destroy()) must still succeed, not be refused.
	if _, release, err := p.sessions.acquireRead(resp.GetSessionId(), resp.GetCapability(), "pages.img.zstd", 1); err != nil {
		t.Errorf("read within the post-CloseReadSession grace period = %v, want success", err)
	} else {
		release()
	}
	// Once the grace period elapses, the session is gone.
	now = now.Add(defaultDeleteGrace + time.Second)
	if _, _, err := p.sessions.acquireRead(resp.GetSessionId(), resp.GetCapability(), "pages.img.zstd", 1); !errors.Is(err, errSessionNotFound) {
		t.Errorf("read after the post-CloseReadSession grace period = %v, want errSessionNotFound", err)
	}

	// Closing again, and closing a session that never existed, both succeed.
	if _, err := p.CloseReadSession(t.Context(), &objectstore.CloseReadSessionRequest{SessionId: resp.GetSessionId()}); err != nil {
		t.Errorf("CloseReadSession again: %v", err)
	}
	if _, err := p.CloseReadSession(t.Context(), &objectstore.CloseReadSessionRequest{SessionId: "never-existed"}); err != nil {
		t.Errorf("CloseReadSession on an unknown session: %v", err)
	}
	if _, err := p.CloseReadSession(t.Context(), &objectstore.CloseReadSessionRequest{}); err != nil {
		t.Errorf("CloseReadSession with no session_id: %v", err)
	}
}

// TestOpenReadSessionRefusesASnapshotURIOutsideTheActorsGrants is the
// regression test for the gap in OpenReadSession's authorization: before
// probeReadAccess, the forced op never touched snapshot_uri at all, so any
// validly authenticated worker-for-actor JWT could open a session against a
// snapshot_uri its actor has no claim to. scopedCredentials models a real
// downscoped GCS/S3 token (design doc §7.2): it serves the actor's own prefix
// and refuses everything else, the same way storage would refuse
// FetchSnapshot's real download of a foreign snapshot.
func TestOpenReadSessionRefusesASnapshotURIOutsideTheActorsGrants(t *testing.T) {
	backend := newMemObjects()
	foreignURI := "gs://" + testBucket + "/root/atespaces/team-a/actors/someone-elses-uid/snapshots/snap1"
	// The foreign snapshot is real and fetchable in principle: only the
	// actor's credential does not cover it. If the object were simply
	// missing, OpenReadSession would correctly refuse for an unrelated
	// reason (NotFound), and this test would not be isolating the
	// authorization gap it exists to catch.
	putSnapshotObject(t, backend, foreignURI, "pages.img.zstd")

	creds := &scopedCredentials{backend: backend, allowedPrefix: testPrefix + "/"}
	p := newReadSessionPlugin(t, creds, t.TempDir())

	_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: foreignURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("OpenReadSession(snapshot_uri outside the actor's grants) = %v, want PermissionDenied", err)
	}
	p.sessions.mu.Lock()
	n := len(p.sessions.byID)
	p.sessions.mu.Unlock()
	if n != 0 {
		t.Errorf("open sessions after a refused OpenReadSession = %d, want 0: a refused request must not consume the session table", n)
	}
}

// TestOpenReadSessionCannotExhaustTheSessionTableWithForeignSnapshots
// reproduces F1's reported denial of service directly: a caller with one
// valid worker-for-actor JWT, repeatedly naming snapshot_uris it has no claim
// to, must never be able to fill the plugin's global session table (S6), and
// a legitimate request for the actor's own snapshot must still succeed
// afterward.
func TestOpenReadSessionCannotExhaustTheSessionTableWithForeignSnapshots(t *testing.T) {
	backend := newMemObjects()
	creds := &scopedCredentials{backend: backend, allowedPrefix: testPrefix + "/"}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	p.sessions.maxSessions = 3 // small enough that exhaustion would be quick if it were possible

	for i := 0; i < 5; i++ {
		foreignURI := fmt.Sprintf("gs://%s/root/atespaces/team-a/actors/foreign-uid-%d/snapshots/snap1", testBucket, i)
		putSnapshotObject(t, backend, foreignURI, "pages.img.zstd")
		_, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
			SnapshotUri: foreignURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("OpenReadSession(foreign snapshot #%d) = %v, want PermissionDenied", i, err)
		}
	}
	p.sessions.mu.Lock()
	n := len(p.sessions.byID)
	p.sessions.mu.Unlock()
	if n != 0 {
		t.Fatalf("open sessions after 5 refused foreign OpenReadSession calls = %d, want 0", n)
	}

	// The actor's own snapshot still gets a session: refusing foreign URIs
	// must not also break the legitimate path.
	putSnapshotObject(t, backend, testURI, "pages.img.zstd")
	if _, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	}); err != nil {
		t.Fatalf("OpenReadSession(own snapshot) after refused foreign attempts = %v", err)
	}
}
