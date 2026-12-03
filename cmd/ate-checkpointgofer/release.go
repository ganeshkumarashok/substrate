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
// section 4 against val (the raw GVISOR_ENFORCE_RELEASE value; pass "" if
// runsc did not set it, which VerifyMatchingRelease documents as the normal
// case for runsc itself but a sidecar-only warning here, since
// ate-checkpointgofer is always a sidecar). It logs to logger - never to
// stdout/stderr directly, so every startup message, including this one,
// lands wherever --log-fd (or its absence) already routes everything else -
// and returns a non-nil error only in the one case spec section 4 requires
// ate-checkpointgofer to refuse to start over: enforcement is active and
// this binary's release does not match the one runsc named.
//
// This mirrors gvisorbinaries.VerifyMatchingRelease's semantics for the
// "called by a sidecar" case (unset: warn, not fail; "SKIP"/"TESTONLY_SKIP":
// warn, not fail, even on a mismatch; otherwise: must match exactly), with
// one deliberate difference: it returns an error instead of panicking, so
// run() (main.go) can fail closed with a controlled exit code and a clear
// log line instead of a bare panic and stack trace.
func checkGVisorRelease(val string, logger *log.Logger) error {
	if val == "" {
		logger.Printf("gvisor release check: %s is not set (is runsc starting this binary directly?); this build is %q",
			enforceReleaseEnvVar, gvisorRelease)
		return nil
	}
	if want, ok := cutReleaseSkip(val, enforceReleaseTestonlySkip); ok {
		logReleaseSkip(logger, want)
		return nil
	}
	if want, ok := cutReleaseSkip(val, enforceReleaseSkip); ok {
		logReleaseSkip(logger, want)
		return nil
	}
	if val != gvisorRelease {
		return fmt.Errorf("%s=%q does not match this binary's release %q: runsc and ate-checkpointgofer must be built from the same gVisor release (the stateipc/urpc wire protocol is gVisor-internal and version-sensitive); refusing to start (S7)",
			enforceReleaseEnvVar, val, gvisorRelease)
	}
	logger.Printf("gvisor release check: %s=%q matches this binary's release", enforceReleaseEnvVar, val)
	return nil
}

// logReleaseSkip logs the outcome of an explicitly-disabled release check (a
// "SKIP"/"TESTONLY_SKIP" form), mirroring the detail
// gvisorbinaries.VerifyMatchingRelease logs for the same cases: whether an
// expected release was even named, and if so whether this build happens to
// match it anyway.
func logReleaseSkip(logger *log.Logger, want string) {
	switch want {
	case "":
		logger.Printf("gvisor release check: not enforced (skip requested); this build is %q", gvisorRelease)
	case gvisorRelease:
		logger.Printf("gvisor release check: not enforced (skip requested); build label %q matches the expected release anyway", gvisorRelease)
	default:
		logger.Printf("gvisor release check: not enforced (skip requested); this build is %q but the expected release is %q", gvisorRelease, want)
	}
}
