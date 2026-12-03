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
	"testing"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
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

func TestCloseReadSessionEndsTheSessionWithoutACapability(t *testing.T) {
	creds := &fakeCredentials{backend: newMemObjects()}
	p := newReadSessionPlugin(t, creds, t.TempDir())
	resp, err := p.OpenReadSession(t.Context(), &objectstore.OpenReadSessionRequest{
		SnapshotUri: testURI, Objects: []string{"pages.img.zstd"}, ActorJwt: "jwt",
	})
	if err != nil {
		t.Fatalf("OpenReadSession: %v", err)
	}
	if _, err := p.CloseReadSession(t.Context(), &objectstore.CloseReadSessionRequest{SessionId: resp.GetSessionId()}); err != nil {
		t.Fatalf("CloseReadSession: %v", err)
	}
	if _, _, err := p.sessions.acquireRead(resp.GetSessionId(), resp.GetCapability(), "pages.img.zstd", 1); err == nil {
		t.Error("a read on a session closed by CloseReadSession must be refused")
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
