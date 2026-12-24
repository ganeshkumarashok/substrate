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

// This file has no OS-specific calls (plain string handling and logging), so
// it builds and tests on any platform, like argv.go/config.go/stats.go - see
// README.md.
package main

import (
	"fmt"
	"log"
	"strings"
)

// enforceReleaseEnvVar is the environment variable runsc sets on every
// sidecar it forks (spec section 4: "runsc passes
// GVISOR_ENFORCE_RELEASE=<its version> (or \"skip:<v>\") to every sidecar:
// the gofer must refuse to start unless it names the release it was built
// against (fail closed on runsc/gofer skew)"). It mirrors
// gvisor.dev/gvisor/runsc/gvisorbinaries's own enforceReleaseEnv and
// VerifyMatchingRelease, whose package doc says this mechanism is "intended
// to be called both by runsc and by every sidecar at startup" specifically
// to "make this skew obvious by panic'ing in the sidecar rather than
// silently failing": the stateipc/urpc wire protocol between runsc and a
// checkpoint gofer is gVisor-internal and not guaranteed stable across
// releases, so a mismatched gofer silently serving requests anyway is
// exactly the failure mode this check exists to convert into a hard, obvious
// error (S7).
const enforceReleaseEnvVar = "GVISOR_ENFORCE_RELEASE"

// Prefixes gvisorbinaries.VerifyMatchingRelease recognizes to disable
// enforcement for a given sidecar process (see its package doc): a bare
// "SKIP"/"TESTONLY_SKIP", or either suffixed with ":<expected release>".
// ate-checkpointgofer mirrors these exactly so that whatever runsc puts in
// GVISOR_ENFORCE_RELEASE (enforced or explicitly not) is understood the same
// way by both the real gVisor sidecars and this one.
const (
	enforceReleaseSkip         = "SKIP"
	enforceReleaseTestonlySkip = "TESTONLY_SKIP"
)

// cutReleaseSkip reports whether val is exactly prefix, or prefix+":"+X, in
// which case it returns X (which may be empty for a bare prefix) and true.
func cutReleaseSkip(val, prefix string) (string, bool) {
	if val == prefix {
		return "", true
	}
	return strings.CutPrefix(val, prefix+":")
}

// checkGVisorRelease enforces the runsc/gofer version-skew check from spec
// section 4 against val (the raw GVISOR_ENFORCE_RELEASE value). It fails
// closed unless val names this binary's exact gVisor release, either directly
// ("<release>") or via runsc's skip-annotated form ("SKIP:<release>" /
// "TESTONLY_SKIP:<release>"). Empty, bare "SKIP", and mismatched labels are
// all rejected (S7).
func checkGVisorRelease(val string, logger *log.Logger) error {
	if val == "" {
		return fmt.Errorf("%s is unset: refusing to start without a release label matching %q (S7)",
			enforceReleaseEnvVar, gvisorRelease)
	}
	if want, ok := cutReleaseSkip(val, enforceReleaseTestonlySkip); ok {
		return checkSkippedRelease(want, logger)
	}
	if want, ok := cutReleaseSkip(val, enforceReleaseSkip); ok {
		return checkSkippedRelease(want, logger)
	}
	if val != gvisorRelease {
		return fmt.Errorf("%s=%q does not match this binary's release %q: runsc and ate-checkpointgofer must be built from the same gVisor release (the stateipc/urpc wire protocol is gVisor-internal and version-sensitive); refusing to start (S7)",
			enforceReleaseEnvVar, val, gvisorRelease)
	}
	logger.Printf("gvisor release check: %s=%q matches this binary's release", enforceReleaseEnvVar, val)
	return nil
}

func checkSkippedRelease(want string, logger *log.Logger) error {
	if want != gvisorRelease {
		return fmt.Errorf("%s skip label %q does not match this binary's release %q: refusing to start (S7)",
			enforceReleaseEnvVar, want, gvisorRelease)
	}
	logger.Printf("gvisor release check: skip form names %q, matching this binary's release", gvisorRelease)
	return nil
}
