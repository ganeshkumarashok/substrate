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

// This file is the seam the integration phase uses to add remote (lazy)
// reads, without having to restructure server.go. It deliberately has no
// gVisor or OS-specific dependency, so it (and remote_test.go) build and
// test on every platform.
//
// What the integration phase adds in remote.go (replacing this file, or a
// new file in this package - either works, since newRemoteFile is just a
// package-level var):
//
//   - import go.ate.dev/substrate/pkg/lazysnapshot (built by units A/C; the
//     replace directive for go.ate.dev/substrate is already in go.mod).
//   - A RangeFetcher backed by lazysnapshot.NewHTTPFetcher(cfg.Socket,
//     cfg.CertSHA256 (decoded), cfg.Session, cfg.Capability (decoded)) - one
//     per gofer process (there is one plugin read session for the whole
//     restore), shared across remoteFile instances it constructs.
//   - On each call: fetch cfg.Index's bytes through that fetcher (as a
//     RangeFetcher.FetchRange of the whole index object; its size is not in
//     ATE_LAZY_RESTORE today, so the integration phase will need to either
//     add it there or have the fetcher expose a way to read "the rest" -
//     this is exactly the kind of wiring decision the seam exists to defer),
//     lazysnapshot.ParseIndex it against cfg.IndexSHA256Bytes, then
//     lazysnapshot.NewReaderAt(idx, fetcher, cfg.Data, ...) for the
//     remoteFile's io.ReaderAt.
//   - Close must send the plugin session DELETE exactly once for the whole
//     gofer process, not once per remoteFile, if more than one remote file
//     is ever configured (today only pages.img is).
package main

import (
	"context"
	"fmt"
	"io"
)

// remoteFile is the minimal surface server.go needs from a remote-backed
// checkpoint file. It is implemented by the integration phase's remote.go
// (the production implementation wraps pkg/lazysnapshot.ReaderAt) and by
// fakeRemoteFile in remote_test.go / server_test.go (for tests that don't
// need a real plugin).
type remoteFile interface {
	io.ReaderAt
	// Size returns the file's logical size in bytes, for stats and for
	// stateio.NewIOReader's callers (today, informational only: stateio
	// itself doesn't need the size up front).
	Size() int64
	// Close releases any resources (e.g. the plugin read session) held by
	// this remoteFile. It is called automatically by the stateio.AsyncReader
	// that wraps it (see openRemote in server.go), since stateio.IOReader's
	// Close method closes its source if it implements io.Closer.
	Close() error
}

// remoteFileConfig carries everything a remoteFile constructor needs,
// gathered once from the parsed config (config.go) plus the specific
// lazyFile entry for the requested name, so that newRemoteFile does not need
// its own copy of config-parsing or validation logic.
type remoteFileConfig struct {
	// Name is the checkpoint file name being opened remotely (e.g.
	// "pages.img").
	Name string
	// Socket, CertSHA256, Session, Capability are the plugin read-session
	// fields from config (spec section 3.1-3.3). CertSHA256 and Capability
	// are already decoded to raw bytes here so that remote.go never needs to
	// re-parse hex/base64, and so that nothing downstream of config.go's
	// validation ever formats the raw capability string into a log or error
	// (S1, S8).
	Socket      string
	CertSHA256  [32]byte
	Session     string
	Capability  []byte
	DataObject  string
	IndexObject string
	IndexSHA256 [32]byte
}

// newRemoteFile constructs a remoteFile for a configured remote checkpoint
// file. The integration phase replaces this package-level variable (from an
// init() in its own remote.go, or simply by editing this default) with one
// backed by pkg/lazysnapshot. Keeping it as a var rather than a plain
// function is what lets tests substitute a fake without touching server.go.
//
// The default implementation always fails closed (S7): this unit
// ("passthrough mode complete; remote mode left as a seam") does not
// implement remote fetching, and a gofer that silently served zeros or
// looped forever instead of erroring would be far worse than one that
// refuses to start.
var newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
	return nil, fmt.Errorf("ate-checkpointgofer: remote lazy reads are not implemented in this build (requested %q); "+
		"this is the passthrough-only build from spec section 4 unit B - see remote.go", cfg.Name)
}
