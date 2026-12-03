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
	"encoding/json"
	"sync"
	"time"
)

// fileStats records what happened when ate-checkpointgofer tried to open
// one checkpoint file, for the stats JSON written to stats_path on Destroy
// (spec section 4). It deliberately carries no file contents, digests of
// file contents, capability, or other sensitive material (S8) - only shape
// and outcome.
type fileStats struct {
	// Source is "local" or "remote".
	Source string `json:"source"`
	// SizeBytes is the file's size, if known at open time.
	SizeBytes int64 `json:"size_bytes,omitempty"`
	// Opened is true if OpenRead succeeded.
	Opened bool `json:"opened"`
	// Error is the open error's message, if OpenRead failed. Errors
	// returned from this package never include sensitive values (see
	// config.go), so this is safe to persist and log.
	Error string `json:"error,omitempty"`
	// Remote is set only for a remote (lazily-fetched) file that opened
	// successfully: pkg/lazysnapshot's own transfer counters plus the
	// timings spec section 4 asks for (first read, last byte served),
	// gathered from the remoteFile's remoteFileStatsProvider (remote.go) at
	// Destroy time, after every reader has already been closed.
	Remote *remoteFileStats `json:"remote,omitempty"`
}

// stats is the top-level shape of the JSON written to stats_path. It is
// intentionally small: ateworker-gvisor logs it after `runsc wait -restore`
// completes (spec section 5), and its purpose is operational visibility
// into which files were served from where and whether any failed to open -
// not a byte-accurate transfer ledger (that lives in the plugin's read
// server and in pkg/lazysnapshot's Stats(), per spec section 2 and 3.2).
type stats struct {
	// Version is ate-checkpointgofer's own build version (main.version).
	Version string `json:"version"`
	// GVisorVersion is the pinned gvisor.dev/gvisor module version this
	// binary was built against (see version.go).
	GVisorVersion string `json:"gvisor_version"`
	// Passthrough is true if the gofer was configured to serve every file
	// from restore_dir.
	Passthrough bool `json:"passthrough"`
	// StartedAt is when the gofer began serving, in RFC 3339.
	StartedAt string `json:"started_at"`
	// EndedAt is when Destroy wrote this file, in RFC 3339.
	EndedAt string `json:"ended_at"`
	// Files maps each of the three checkpoint file names that were
	// requested to what happened.
	Files map[string]fileStats `json:"files"`
}

// statsRecorder accumulates fileStats under a mutex; OpenRead may in
// principle be called concurrently by the stateipc server (Open RPCs are not
// documented as serialized), so this must be safe for concurrent use.
type statsRecorder struct {
	mu        sync.Mutex
	startedAt time.Time
	files     map[string]fileStats
}

func newStatsRecorder() *statsRecorder {
	return &statsRecorder{
		startedAt: time.Now().UTC(),
		files:     make(map[string]fileStats),
	}
}

// recordOpen records a successful OpenRead of name.
func (s *statsRecorder) recordOpen(name string, local bool, size int64) {
	source := "remote"
	if local {
		source = "local"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[name] = fileStats{
		Source:    source,
		SizeBytes: size,
		Opened:    true,
	}
}

// recordOpenErr records a failed OpenRead of name. err's message is
// persisted verbatim, so callers must never construct err from sensitive
// values (see config.go and server.go, which take care to avoid this).
func (s *statsRecorder) recordOpenErr(name string, local bool, err error) {
	source := "remote"
	if local {
		source = "local"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[name] = fileStats{
		Source: source,
		Error:  err.Error(),
	}
}

// attachRemoteStats records rs as name's remote transfer stats, if name was
// already recorded by a prior recordOpen (it always will have been, since
// openRemote only ever gets a remoteFileStatsProvider to pass here after its
// own recordOpen already succeeded - see server.go). A name attachRemoteStats
// does not recognize is silently ignored rather than fabricating a bare
// entry for it: this is purely an addition to a file's existing stats, never
// a second way to record that a file was opened.
func (s *statsRecorder) attachRemoteStats(name string, rs remoteFileStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.files[name]
	if !ok {
		return
	}
	rsCopy := rs
	fs.Remote = &rsCopy
	s.files[name] = fs
}

// snapshot returns the current stats document.
func (s *statsRecorder) snapshot(passthrough bool) stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	files := make(map[string]fileStats, len(s.files))
	for k, v := range s.files {
		files[k] = v
	}
	return stats{
		Version:       version,
		GVisorVersion: gvisorModuleVersion(),
		Passthrough:   passthrough,
		StartedAt:     s.startedAt.Format(time.RFC3339),
		EndedAt:       time.Now().UTC().Format(time.RFC3339),
		Files:         files,
	}
}

// marshal renders the stats document as indented JSON, for a readable
// stats.json.
func (st stats) marshal() ([]byte, error) {
	return json.MarshalIndent(st, "", "  ")
}
