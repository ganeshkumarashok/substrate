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
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/cmd/atelet/internal/ateletpath"
	"go.ate.dev/substrate/cmd/atelet/internal/filecache"
	"go.ate.dev/substrate/cmd/atelet/internal/snapshottracker"
	"go.ate.dev/substrate/internal/ateattr"
	"go.ate.dev/substrate/internal/objectstoreplugin"
	"go.ate.dev/substrate/internal/objectstoreplugin/objectstoreplugintest"
	"go.ate.dev/substrate/internal/proto/ateletpb"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/pkg/objectstorage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/utils/clock"
)

// --- lazyFailedSet --------------------------------------------------------

func TestLazyFailedSet(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newLazyFailedSet()
	s.now = func() time.Time { return now }

	if s.contains("snap-1") {
		t.Fatal("empty set contains snap-1")
	}
	s.mark("snap-1")
	if !s.contains("snap-1") {
		t.Fatal("set does not contain snap-1 right after marking it")
	}
	if s.contains("snap-2") {
		t.Fatal("set contains snap-2, which was never marked")
	}

	// Still within the TTL.
	now = now.Add(lazyRestoreFailedTTL - time.Second)
	if !s.contains("snap-1") {
		t.Fatal("entry expired before its TTL elapsed")
	}

	// Past the TTL: treated as absent, and forgotten.
	now = now.Add(2 * time.Second)
	if s.contains("snap-1") {
		t.Fatal("entry did not expire after its TTL elapsed")
	}
	if _, ok := s.cache.Get("snap-1"); ok {
		t.Error("expired entry was not removed from the underlying cache")
	}
}

func TestLazyFailedSetBoundedByLRU(t *testing.T) {
	s := newLazyFailedSet()
	// Fill past capacity; the LRU evicts the oldest entry rather than
	// growing without bound.
	for i := 0; i < lazyRestoreFailedCapacity+1; i++ {
		s.mark("snap-" + strconv.Itoa(i))
	}
	if s.cache.Len() > lazyRestoreFailedCapacity {
		t.Errorf("cache len = %d, want <= %d", s.cache.Len(), lazyRestoreFailedCapacity)
	}
}

// --- lazyRestoreEligible ---------------------------------------------------

func TestLazyRestoreEligible(t *testing.T) {
	const snapshotUUID = "snap-1"
	digest := strings.Repeat("ab", 32)

	baseRec := func() *sandboxAssetsRecord {
		return &sandboxAssetsRecord{LazyIndexes: map[string]string{lazyRestoreFileName: digest}}
	}

	tests := []struct {
		name         string
		lazyFlag     bool
		directLocal  bool
		fidelity     ateletpb.SnapshotFidelity
		sharing      ateletpb.SnapshotSharing
		withCache    bool
		runtimeClass string
		rec          *sandboxAssetsRecord
		minBytes     int64
		failedMark   bool
		want         bool
	}{
		{
			name:         "eligible",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         true,
		},
		{
			name:         "flag off",
			lazyFlag:     false,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "direct local",
			lazyFlag:     true,
			directLocal:  true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "downgraded fidelity VOLUMES skips lazy (NEW-1)",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "downgraded fidelity ROOTFS skips lazy (NEW-1)",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_ROOTFS,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "shared snapshot with snapshotCache enabled skips lazy (A2)",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			sharing:      ateletpb.SnapshotSharing_SNAPSHOT_SHARING_SHARED,
			withCache:    true,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "below minBytes threshold skips lazy",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec: &sandboxAssetsRecord{
				LazyIndexes:   map[string]string{lazyRestoreFileName: digest},
				LazyFileSizes: map[string]int64{lazyRestoreFileName: 64 << 20},
			},
			minBytes: 256 << 20,
			want:     false,
		},
		{
			name:         "meets minBytes threshold allows lazy",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec: &sandboxAssetsRecord{
				LazyIndexes:   map[string]string{lazyRestoreFileName: digest},
				LazyFileSizes: map[string]int64{lazyRestoreFileName: 512 << 20},
			},
			minBytes: 256 << 20,
			want:     true,
		},
		{
			name:         "runtime is microvm",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "microvm",
			rec:          baseRec(),
			want:         false,
		},
		{
			name:         "manifest has no index",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          &sandboxAssetsRecord{},
			want:         false,
		},
		{
			name:         "manifest has an index for another file only",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          &sandboxAssetsRecord{LazyIndexes: map[string]string{"other.img": digest}},
			want:         false,
		},
		{
			name:         "snapshot recently failed lazy restore",
			lazyFlag:     true,
			fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
			runtimeClass: "gvisor",
			rec:          baseRec(),
			failedMark:   true,
			want:         false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Atelet{
				lazyRestore:         tt.lazyFlag,
				lazyRestoreMinBytes: tt.minBytes,
				lazyFailed:          newLazyFailedSet(),
			}
			if tt.withCache {
				cache, err := filecache.New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				s.snapshotCache = cache
			}
			if tt.failedMark {
				s.lazyFailed.mark(snapshotUUID)
			}
			durable := &ateletpb.ObjectStorage{Sharing: tt.sharing}
			got := s.lazyRestoreEligible(tt.directLocal, tt.fidelity, durable, tt.runtimeClass, tt.rec, snapshotUUID)
			if got != tt.want {
				t.Errorf("lazyRestoreEligible = %v, want %v", got, tt.want)
			}
		})
	}
}

// --- withoutFile ------------------------------------------------------------

func TestWithoutFile(t *testing.T) {
	got := withoutFile([]string{"checkpoint.img", "pages.img", "pages_meta.img"}, "pages.img")
	want := []string{"checkpoint.img", "pages_meta.img"}
	if len(got) != len(want) {
		t.Fatalf("withoutFile = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("withoutFile = %v, want %v", got, want)
		}
	}
	// A file not present is a no-op, and the function never mutates its
	// input slice's backing array in a way the caller would notice.
	in := []string{"a", "b"}
	if out := withoutFile(in, "z"); len(out) != 2 {
		t.Errorf("withoutFile with an absent name = %v, want [a b]", out)
	}
}

// --- sandboxAssetsRecord.LazyIndexes round trip ----------------------------

func TestSandboxAssetsRecordLazyIndexesRoundTrip(t *testing.T) {
	rec := sandboxAssetsRecord{
		SandboxClass:  "gvisor",
		SnapshotFiles: []string{"checkpoint.img", "pages.img"},
		LazyIndexes:   map[string]string{"pages.img": strings.Repeat("cd", 32)},
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"lazyIndexes"`) {
		t.Errorf("marshaled manifest does not contain lazyIndexes: %s", b)
	}
	var got sandboxAssetsRecord
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.LazyIndexes["pages.img"] != rec.LazyIndexes["pages.img"] {
		t.Errorf("round-tripped lazyIndexes = %v, want %v", got.LazyIndexes, rec.LazyIndexes)
	}

	// omitempty: a record with no lazy index never grows the manifest.
	plain := sandboxAssetsRecord{SandboxClass: "gvisor"}
	b, err = json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "lazyIndexes") {
		t.Errorf("manifest with no lazy index mentions lazyIndexes: %s", b)
	}
}

// --- uploadSnapshot indexing -----------------------------------------------

// indexingNodePlugin wraps a real NodePlugin's FetchSnapshot but answers
// UploadSnapshot itself, so a test can control what index_sha256 (if any) is
// returned for the requested index_files, without the real plugin (which
// does not implement indexing) in the way.
type indexingNodePlugin struct {
	objectstore.NodeProviderClient
	mu       sync.Mutex
	reqs     []*objectstore.UploadSnapshotRequest
	indexes  map[string][]byte
	passThru *objectstoreplugin.NodePlugin
}

func (p *indexingNodePlugin) UploadSnapshot(ctx context.Context, req *objectstore.UploadSnapshotRequest, _ ...grpc.CallOption) (*objectstore.UploadSnapshotResponse, error) {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	if _, err := p.passThru.UploadSnapshot(ctx, req); err != nil {
		return nil, err
	}
	resp := &objectstore.UploadSnapshotResponse{}
	if len(req.GetIndexFiles()) > 0 && p.indexes != nil {
		resp.IndexSha256 = map[string][]byte{}
		for _, name := range req.GetIndexFiles() {
			if digest, ok := p.indexes[name]; ok {
				resp.IndexSha256[name] = digest
			}
		}
	}
	return resp, nil
}

func (p *indexingNodePlugin) requests() []*objectstore.UploadSnapshotRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*objectstore.UploadSnapshotRequest(nil), p.reqs...)
}

func newIndexingPlugin(t *testing.T, store objectstorage.ObjectStorage, indexes map[string][]byte) *indexingNodePlugin {
	t.Helper()
	plugin, err := objectstoreplugin.NewNodePlugin(store, "/", objectstorage.DefaultUploadMemory)
	if err != nil {
		t.Fatal(err)
	}
	p := &indexingNodePlugin{indexes: indexes, passThru: plugin}
	p.NodeProviderClient = objectstoreplugintest.NodeClient(plugin)
	return p
}

func TestUploadSnapshotIndexing(t *testing.T) {
	digest := bytes.Repeat([]byte{0x42}, 32)

	tests := []struct {
		name          string
		lazyIndex     bool
		sandboxClass  string
		files         []string
		pluginIndexes map[string][]byte
		wantRequested []string
		wantManifest  string
	}{
		{
			name:          "indexes pages.img when enabled on gvisor",
			lazyIndex:     true,
			sandboxClass:  "gvisor",
			files:         []string{"checkpoint.img", "pages.img"},
			pluginIndexes: map[string][]byte{"pages.img": digest},
			wantRequested: []string{"pages.img"},
			wantManifest:  hex.EncodeToString(digest),
		},
		{
			name:          "flag off: never requested",
			lazyIndex:     false,
			sandboxClass:  "gvisor",
			files:         []string{"checkpoint.img", "pages.img"},
			pluginIndexes: map[string][]byte{"pages.img": digest},
		},
		{
			name:          "non-gvisor sandbox: never requested",
			lazyIndex:     true,
			sandboxClass:  "microvm",
			files:         []string{"checkpoint.img", "pages.img"},
			pluginIndexes: map[string][]byte{"pages.img": digest},
		},
		{
			name:          "no pages.img in this snapshot: never requested",
			lazyIndex:     true,
			sandboxClass:  "gvisor",
			files:         []string{"checkpoint.img"},
			pluginIndexes: map[string][]byte{"pages.img": digest},
		},
		{
			name:          "plugin returns no digest: upload still succeeds, nothing recorded",
			lazyIndex:     true,
			sandboxClass:  "gvisor",
			files:         []string{"checkpoint.img", "pages.img"},
			pluginIndexes: nil,
			wantRequested: []string{"pages.img"},
			wantManifest:  "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingObjectStorage{}
			plugin := newIndexingPlugin(t, store, tc.pluginIndexes)
			s := &Atelet{
				objectStorePlugin:  plugin,
				workerActorJWTs:    testWorkerActorJWTs(),
				snapshotScratchDir: t.TempDir(),
				snapshots:          snapshottracker.New(t.Context(), nil, clock.RealClock{}),
				snapshotLazyIndex:  tc.lazyIndex,
			}
			uri, err := resources.ParseSnapshotURI(pausedSnapshotURI)
			if err != nil {
				t.Fatal(err)
			}
			rec := &sandboxAssetsRecord{SandboxClass: tc.sandboxClass, SnapshotFiles: tc.files}
			srcDir := t.TempDir()
			contents := map[string]string{}
			for _, f := range tc.files {
				contents[f] = "x"
			}
			writeLocalSnapshot(t, srcDir, *rec, contents)
			if err := s.uploadSnapshot(t.Context(), testActor, uri, srcDir, rec); err != nil {
				t.Fatalf("uploadSnapshot: %v", err)
			}

			var gotRequested []string
			for _, req := range plugin.requests() {
				gotRequested = append(gotRequested, req.GetIndexFiles()...)
			}
			if len(gotRequested) != len(tc.wantRequested) {
				t.Fatalf("index_files requested = %v, want %v", gotRequested, tc.wantRequested)
			}
			for i, name := range tc.wantRequested {
				if gotRequested[i] != name {
					t.Fatalf("index_files requested = %v, want %v", gotRequested, tc.wantRequested)
				}
			}

			var manifestKey string
			for _, k := range store.keys() {
				if strings.HasSuffix(k, "/"+sandboxManifestName) {
					manifestKey = k
				}
			}
			if manifestKey == "" {
				t.Fatalf("no manifest uploaded; objects = %v", store.keys())
			}
			store.mu.Lock()
			manifestBytes := store.objects[manifestKey]
			store.mu.Unlock()
			var got sandboxAssetsRecord
			if err := json.Unmarshal(manifestBytes, &got); err != nil {
				t.Fatalf("decoding uploaded manifest: %v", err)
			}
			if got.LazyIndexes["pages.img"] != tc.wantManifest {
				t.Errorf("manifest lazyIndexes[pages.img] = %q, want %q", got.LazyIndexes["pages.img"], tc.wantManifest)
			}
		})
	}
}

// --- end-to-end Restore lazy path ------------------------------------------

// fakeLazySessionPlugin wraps a real NodeProviderClient (FetchSnapshot and
// UploadSnapshot delegate to it, exercising the real plugin's object naming)
// but lets a test control OpenReadSession and CloseReadSession directly, so
// Restore's lazy-restore decision can be exercised without a real TLS read
// server (that belongs to internal/objectstoreplugin's own tests).
type fakeLazySessionPlugin struct {
	objectstore.NodeProviderClient
	openResp *objectstore.OpenReadSessionResponse
	openErr  error

	mu         sync.Mutex
	openReqs   []*objectstore.OpenReadSessionRequest
	closeCalls []string
}

func (p *fakeLazySessionPlugin) OpenReadSession(_ context.Context, req *objectstore.OpenReadSessionRequest, _ ...grpc.CallOption) (*objectstore.OpenReadSessionResponse, error) {
	p.mu.Lock()
	p.openReqs = append(p.openReqs, req)
	p.mu.Unlock()
	if p.openErr != nil {
		return nil, p.openErr
	}
	return p.openResp, nil
}

func (p *fakeLazySessionPlugin) CloseReadSession(_ context.Context, req *objectstore.CloseReadSessionRequest, _ ...grpc.CallOption) (*objectstore.CloseReadSessionResponse, error) {
	p.mu.Lock()
	p.closeCalls = append(p.closeCalls, req.GetSessionId())
	p.mu.Unlock()
	return &objectstore.CloseReadSessionResponse{}, nil
}

func (p *fakeLazySessionPlugin) opens() []*objectstore.OpenReadSessionRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*objectstore.OpenReadSessionRequest(nil), p.openReqs...)
}

func (p *fakeLazySessionPlugin) closes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.closeCalls...)
}

// lazyRestoreFixture is everything one lazy-restore Restore() test case
// shares: a durable snapshot with checkpoint.img, pages_meta.img and
// pages.img, whose manifest already records a lazyIndexes digest for
// pages.img, and a plugin whose OpenReadSession/CloseReadSession a test can
// drive directly.
type lazyRestoreFixture struct {
	s        *Atelet
	worker   *fakeWorker
	plugin   *fakeLazySessionPlugin
	actorUID string
	req      *ateletpb.RestoreRequest
	release  gvisorTestRelease
}

const lazyIndexDigest = "ab0000000000000000000000000000000000000000000000000000000000cd"

func newLazyRestoreFixture(t *testing.T, lazyFlag bool) *lazyRestoreFixture {
	t.Helper()
	useTempNodeDirs(t)
	const (
		atespace     = "ate-demo"
		actorName    = "counter"
		actorUID     = "01234567-89ab-cdef-0123-456789abcdef"
		workerPodUID = "5f1c0d2e-3a4b-4c5d-8e9f-0a1b2c3d4e5f"
		snapshotName = "lazy-snap-1"
	)

	// The worker only reads back checkpoint.img and pages_meta.img: a lazy
	// restore never downloads pages.img, so asking the worker to read it
	// back would fail even on a correct implementation.
	worker := &fakeWorker{snapshotFiles: map[string]string{"checkpoint.img": "", "pages_meta.img": ""}}
	serveFakeWorker(t, worker)

	release := newGVisorTestRelease(t)
	sandboxRec := testSandboxRecord(release)

	store := &recordingObjectStorage{}
	realPlugin, err := objectstoreplugin.NewNodePlugin(store, "/", objectstorage.DefaultUploadMemory)
	if err != nil {
		t.Fatal(err)
	}
	plugin := &fakeLazySessionPlugin{NodeProviderClient: objectstoreplugintest.NodeClient(realPlugin)}

	s := &Atelet{
		objectStorePlugin:  plugin,
		workerActorJWTs:    testWorkerActorJWTs(),
		snapshotScratchDir: t.TempDir(),
		snapshots:          snapshottracker.New(t.Context(), nil, clock.RealClock{}),
		sandboxAssetCache:  newTestAssetCache(t),
		runtimes:           newRuntimeIndex(),
		checkpointTimeout:  defaultCheckpointTimeout,
		workerDialer:       newWorkerDialer(1),
		imageCache:         newImageVolumeStore(t),
		anonGCSClient:      fakeObjectStorage{data: release.tarball},
		systemInfoVolumes:  newSystemInfoVolumeRefresher(nil, nil),
		lazyFailed:         newLazyFailedSet(),
	}
	advertiseRuntime(t, s, sandboxRec)

	uri, err := resources.ParseSnapshotURI(pausedSnapshotURI)
	if err != nil {
		t.Fatal(err)
	}
	manifestRec := sandboxAssetsRecord{
		SandboxClass:  "gvisor",
		Assets:        map[string]assetEntry{gvisorAssetName: release.entry},
		SnapshotFiles: []string{"checkpoint.img", "pages_meta.img", "pages.img"},
		LazyIndexes:   map[string]string{lazyRestoreFileName: lazyIndexDigest},
	}
	srcDir := t.TempDir()
	writeLocalSnapshot(t, srcDir, manifestRec, map[string]string{
		"checkpoint.img": "the-checkpoint",
		"pages_meta.img": "the-pages-meta",
		"pages.img":      "the-pages",
	})
	if err := s.uploadSnapshot(t.Context(), testActor, uri, srcDir, &manifestRec); err != nil {
		t.Fatalf("seeding durable snapshot: %v", err)
	}
	// Enable lazyRestore after seeding so seeding preserves the fixture's
	// synthetic lazyIndexDigest rather than re-indexing pages.img.
	s.lazyRestore = lazyFlag

	host := imageVolumeTestRegistry(t)
	pinnedImage := pushTestImage(t, host+"/actor:v1", singleFileLayer(t, "bin/app", "app"))
	spec := &ateletpb.WorkloadSpec{
		Containers: []*ateletpb.Container{{Name: "app", Image: pinnedImage, Command: []string{"/bin/app"}}},
	}

	return &lazyRestoreFixture{
		s: s, worker: worker, plugin: plugin, actorUID: actorUID, release: release,
		req: &ateletpb.RestoreRequest{
			Atespace:              atespace,
			ActorName:             actorName,
			ActorUid:              actorUID,
			ActorTemplateAtespace: "default",
			ActorTemplateName:     "counter",
			WorkerPodUid:          workerPodUID,
			SandboxRuntime:        runtimeFor(t, sandboxRec),
			Spec:                  spec,
			Snapshot: &ateletpb.Snapshot{
				SnapshotUuid: snapshotName,
				Generation:   1,
				Fidelity:     ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
				Object:       &ateletpb.ObjectStorage{SnapshotUri: pausedSnapshotURI},
			},
		},
	}
}

// restoreDirHasFile reports whether the actor's restore directory has name
// in it (used to check pages.img was, or was not, downloaded).
func restoreDirHasFile(actorUID, name string) bool {
	_, err := os.Stat(filepath.Join(ateletpath.RestoreStateDir(actorUID), name))
	return err == nil
}

func TestRestoreLazyPath_FlagOffIsUnchanged(t *testing.T) {
	f := newLazyRestoreFixture(t, false)
	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(f.plugin.opens()) != 0 {
		t.Error("OpenReadSession called with --lazy-restore off")
	}
	if got := f.worker.lastRestore().GetLazyRestore(); got != nil {
		t.Errorf("lazy_restore sent to the worker = %v, want nil", got)
	}
	if !restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("pages.img was not downloaded, even though --lazy-restore is off")
	}
}

func TestRestoreLazyPath_UnimplementedFallsBackToFull(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	f.plugin.openErr = status.Error(codes.Unimplemented, "no read sessions here")

	inst, reader := newTestInstruments(t)
	f.s.instruments = inst

	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(f.plugin.opens()) != 1 {
		t.Fatalf("OpenReadSession called %d times, want 1", len(f.plugin.opens()))
	}
	if got := f.worker.lastRestore().GetLazyRestore(); got != nil {
		t.Errorf("lazy_restore sent to the worker = %v, want nil (fell back to full)", got)
	}
	if !restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("pages.img was not downloaded after falling back to a full restore")
	}

	m := collectHistogram(t, reader, restoreDurationMetric)
	byPhase := phaseValues(t, m)
	total := byPhase[ateattr.SnapshotPhaseTotal]
	if v := attrString(t, total, ateattr.RestoreModeKey); v != ateattr.RestoreModeFull {
		t.Errorf("restore_mode = %q, want %q", v, ateattr.RestoreModeFull)
	}
}

func TestRestoreLazyPath_Success(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	wantSessionID := "session-xyz"
	wantCapability := bytes.Repeat([]byte{0x11}, 32)
	wantSocket := "/var/lib/ate/objectstore-read/read.sock"
	wantCertDigest := bytes.Repeat([]byte{0x22}, 32)
	f.plugin.openResp = &objectstore.OpenReadSessionResponse{
		SessionId:        wantSessionID,
		Capability:       wantCapability,
		SocketPath:       wantSocket,
		ServerCertSha256: wantCertDigest,
	}

	inst, reader := newTestInstruments(t)
	f.s.instruments = inst

	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	opens := f.plugin.opens()
	if len(opens) != 1 {
		t.Fatalf("OpenReadSession called %d times, want 1", len(opens))
	}
	if got := opens[0].GetObjects(); len(got) != 2 || got[0] != "pages.img.zstd" || got[1] != "pages.img.zidx" {
		t.Errorf("OpenReadSession objects = %v, want [pages.img.zstd pages.img.zidx]", got)
	}

	lr := f.worker.lastRestore().GetLazyRestore()
	if lr == nil {
		t.Fatal("lazy_restore not sent to the worker on a successful session")
	}
	if lr.GetSessionId() != wantSessionID {
		t.Errorf("session_id = %q, want %q", lr.GetSessionId(), wantSessionID)
	}
	if !bytes.Equal(lr.GetCapability(), wantCapability) {
		t.Errorf("capability = %x, want %x", lr.GetCapability(), wantCapability)
	}
	if lr.GetSocketPath() != wantSocket {
		t.Errorf("socket_path = %q, want %q", lr.GetSocketPath(), wantSocket)
	}
	if !bytes.Equal(lr.GetServerCertSha256(), wantCertDigest) {
		t.Errorf("server_cert_sha256 = %x, want %x", lr.GetServerCertSha256(), wantCertDigest)
	}
	lf := lr.GetFiles()[lazyRestoreFileName]
	if lf.GetDataObject() != "pages.img.zstd" || lf.GetIndexObject() != "pages.img.zidx" || lf.GetIndexSha256() != lazyIndexDigest {
		t.Errorf("files[pages.img] = %+v, want data/index object names and digest %q", lf, lazyIndexDigest)
	}

	if restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("pages.img was downloaded even though the restore went lazy")
	}
	if len(f.plugin.closes()) != 0 {
		t.Errorf("CloseReadSession called %v times on a successful restore, want 0", f.plugin.closes())
	}

	m := collectHistogram(t, reader, restoreDurationMetric)
	byPhase := phaseValues(t, m)
	total := byPhase[ateattr.SnapshotPhaseTotal]
	if v := attrString(t, total, ateattr.RestoreModeKey); v != ateattr.RestoreModeLazy {
		t.Errorf("restore_mode = %q, want %q", v, ateattr.RestoreModeLazy)
	}
}

func TestRestoreLazyPath_WorkerFailureClosesSessionAndMarksFailed(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	f.plugin.openResp = &objectstore.OpenReadSessionResponse{
		SessionId:        "session-abc",
		Capability:       bytes.Repeat([]byte{0x33}, 32),
		SocketPath:       "/var/lib/ate/objectstore-read/read.sock",
		ServerCertSha256: bytes.Repeat([]byte{0x44}, 32),
	}
	f.worker.restoreErr = status.Error(codes.Internal, "sandbox did not come up")

	if _, err := f.s.Restore(t.Context(), f.req); err == nil {
		t.Fatal("Restore succeeded despite the worker failing")
	}

	closes := f.plugin.closes()
	if len(closes) != 1 || closes[0] != "session-abc" {
		t.Errorf("CloseReadSession calls = %v, want exactly [session-abc]", closes)
	}
	if !f.s.lazyFailed.contains(f.req.GetSnapshot().GetSnapshotUuid()) {
		t.Error("snapshot UUID not recorded in the lazy-failed set after the worker failed")
	}

	// A retry (ate-api-server would call Restore again) now restores fully,
	// without even trying to open a lazy session.
	f.worker.restoreErr = nil
	f.plugin.openResp = nil
	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("retry Restore: %v", err)
	}
	if len(f.plugin.opens()) != 1 {
		t.Errorf("OpenReadSession called again on the retry, want it skipped (lazy-failed set)")
	}
	if !restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("retry did not download pages.img in full")
	}
}

func TestRestoreLazyPath_AlreadyFailedSetSkipsSession(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	f.s.lazyFailed.mark(f.req.GetSnapshot().GetSnapshotUuid())
	f.plugin.openResp = &objectstore.OpenReadSessionResponse{
		SessionId:        "should-not-be-used",
		Capability:       bytes.Repeat([]byte{0x55}, 32),
		SocketPath:       "/var/lib/ate/objectstore-read/read.sock",
		ServerCertSha256: bytes.Repeat([]byte{0x66}, 32),
	}

	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(f.plugin.opens()) != 0 {
		t.Error("OpenReadSession called even though this snapshot is in the lazy-failed set")
	}
	if !restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("restore did not fall back to downloading pages.img in full")
	}
}

func TestRestoreLazyPath_DirectLocalSkipsSession(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	// Prime a usable local copy, as readLocalSnapshot requires, so this
	// restore takes the directLocal path instead of reading from object
	// storage.
	localDir := ateletpath.LocalSnapshotDir(f.actorUID, f.req.GetSnapshot().GetSnapshotUuid())
	manifestRec := sandboxAssetsRecord{
		SandboxClass:  "gvisor",
		Assets:        map[string]assetEntry{gvisorAssetName: f.release.entry},
		SnapshotFiles: []string{"checkpoint.img", "pages_meta.img", "pages.img"},
		LazyIndexes:   map[string]string{lazyRestoreFileName: lazyIndexDigest},
		BootID:        f.s.bootID,
	}
	writeLocalSnapshot(t, localDir, manifestRec, map[string]string{
		"checkpoint.img": "local-checkpoint",
		"pages_meta.img": "local-pages-meta",
		"pages.img":      "local-pages",
	})

	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(f.plugin.opens()) != 0 {
		t.Error("OpenReadSession called on a directLocal restore")
	}
	if !f.worker.preserveRestoreDir {
		t.Error("restore did not take the directLocal path")
	}
}

func TestRestoreLazyPath_ResourceExhaustedFallsBackToFull(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	f.plugin.openErr = status.Error(codes.ResourceExhausted, "too many open read sessions")

	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore on ResourceExhausted = %v, want fallback to full restore", err)
	}
	if got := f.worker.lastRestore().GetLazyRestore(); got != nil {
		t.Errorf("lazy_restore sent to worker = %v, want nil", got)
	}
	if !restoreDirHasFile(f.actorUID, "pages.img") {
		t.Error("pages.img was not downloaded after ResourceExhausted fallback")
	}
}

func TestRestoreLazyPath_FidelityDowngradeSkipsLazy(t *testing.T) {
	for _, fidelity := range []ateletpb.SnapshotFidelity{
		ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES,
		ateletpb.SnapshotFidelity_SNAPSHOT_FIDELITY_ROOTFS,
	} {
		t.Run(fidelity.String(), func(t *testing.T) {
			f := newLazyRestoreFixture(t, true)
			f.req.Snapshot.Fidelity = fidelity
			if _, err := f.s.Restore(t.Context(), f.req); err != nil {
				t.Fatalf("Restore(%v) = %v, want nil", fidelity, err)
			}
			if len(f.plugin.opens()) != 0 {
				t.Errorf("OpenReadSession called on downgraded fidelity %v", fidelity)
			}
			if got := f.worker.lastRestore().GetLazyRestore(); got != nil {
				t.Errorf("lazy_restore sent on downgraded fidelity %v", fidelity)
			}
		})
	}
}

func TestRestoreLazyPath_RevokesSessionOnTerminate(t *testing.T) {
	f := newLazyRestoreFixture(t, true)
	f.plugin.openResp = &objectstore.OpenReadSessionResponse{
		SessionId:        "session-live",
		Capability:       bytes.Repeat([]byte{0x77}, 32),
		SocketPath:       "/var/lib/ate/objectstore-read/read.sock",
		ServerCertSha256: bytes.Repeat([]byte{0x88}, 32),
	}
	if _, err := f.s.Restore(t.Context(), f.req); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(f.plugin.closes()) != 0 {
		t.Fatalf("closes after Restore = %v, want none", f.plugin.closes())
	}
	f.s.revokeActiveLazySession(t.Context(), f.actorUID)
	closes := f.plugin.closes()
	if len(closes) != 1 || closes[0] != "session-live" {
		t.Errorf("closes after revokeActiveLazySession = %v, want [session-live]", closes)
	}
	// Idempotent second revoke does not re-close.
	f.s.revokeActiveLazySession(t.Context(), f.actorUID)
	if len(f.plugin.closes()) != 1 {
		t.Errorf("second revoke called CloseReadSession again: %v", f.plugin.closes())
	}
}
