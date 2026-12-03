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
