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

import "runtime/debug"

// version is ate-checkpointgofer's own build version. It is set with
// -ldflags "-X main.version=...", typically a git describe of the substrate
// repo (see hack/build-checkpointgofer.sh). It defaults to "dev" for
// unversioned builds (e.g. `go test`, `go run`).
var version = "dev"

// gvisorRelease is the gVisor release-label string (e.g. "release-20261102.0")
// this binary must match via GVISOR_ENFORCE_RELEASE (spec section 4):
// runsc's own version-skew check (gvisor.dev/gvisor/runsc/gvisorbinaries),
// mirrored here in release.go so that ate-checkpointgofer fails closed on a
// runsc/gofer release mismatch instead of silently serving requests over a
// URPC wire protocol that is not guaranteed stable across gVisor releases.
//
// This is deliberately a different string from the gvisor.dev/gvisor pseudo-
// version in go.mod (and from gvisorModuleVersion, which reports that
// pseudo-version): runsc's own release build embeds its release label via
// its own build process (a different string shape than a Go module pseudo-
// version - e.g. "release-20261102.0" vs
// "v0.0.0-20261102110059-1cea747efe8d"), so there is no mechanical way to
// derive one from the other, and gVisor's pinned version metadata does not
// expose it at build time for us to read back the way gvisorModuleVersion
// does. Bump this constant in lock step with the `require gvisor.dev/gvisor`
// line in go.mod whenever either changes (see README.md's "Pinning the
// gVisor version"); this is the single place to do it.
var gvisorRelease = "release-20261102.0"

// gvisorModuleVersion is required to exactly match the runsc binary in the
// SandboxConfig gVisor asset, since the URPC wire protocol between runsc and
// runsc-checkpointgofer is gVisor-internal and not guaranteed stable across
// versions (spec section 4). Rather than duplicating the pinned version as a
// second ldflags-injected string (which could drift from go.mod), this reads
// it back out of the binary's embedded module build info, which the Go
// toolchain populates from go.mod/go.sum automatically and which survives
// -trimpath and -ldflags="-s -w" (unlike debug symbols, build info is stored
// in its own binary section). The single place to bump the gVisor pin is the
// gvisor.dev/gvisor require line in go.mod; see README.md.
func gvisorModuleVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown (no build info)"
	}
	for _, dep := range bi.Deps {
		if dep.Path == "gvisor.dev/gvisor" {
			if dep.Replace != nil {
				return dep.Replace.Version
			}
			return dep.Version
		}
	}
	return "unknown (gvisor.dev/gvisor not in build info)"
}
