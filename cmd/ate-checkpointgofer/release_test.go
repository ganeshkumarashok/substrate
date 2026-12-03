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
	"io"
	"log"
	"strings"
	"testing"
)

// discardLogger returns a *log.Logger that writes nowhere. This file has no
// OS-specific calls (see release.go's doc comment) and so must build and
// test on any platform; testLogger (server_test.go, linux-only) is not
// available here for that reason.
func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

// TestCheckGVisorReleaseMatch is a regression test for F1: before the fix,
// GVISOR_ENFORCE_RELEASE was never read anywhere in this package, so a
// runsc/gofer release skew would start serving requests over the
// gVisor-internal, version-sensitive stateipc/urpc protocol instead of
// failing closed. This (and the sibling tests below) exercise
// checkGVisorRelease directly; TestRunFailsOnGVisorReleaseMismatch in
// main_test.go additionally confirms it is actually wired into run().
func TestCheckGVisorReleaseMatch(t *testing.T) {
	if err := checkGVisorRelease(gvisorRelease, discardLogger()); err != nil {
		t.Errorf("checkGVisorRelease(%q) = %v, want nil (exact match)", gvisorRelease, err)
	}
}

func TestCheckGVisorReleaseMismatch(t *testing.T) {
	err := checkGVisorRelease("release-not-the-one-this-binary-was-built-against", discardLogger())
	if err == nil {
		t.Fatal("checkGVisorRelease succeeded on a mismatched release, want a fail-closed error (S7)")
	}
	if !strings.Contains(err.Error(), gvisorRelease) {
		t.Errorf("error = %v, want it to name this binary's release %q", err, gvisorRelease)
	}
}

func TestCheckGVisorReleaseUnsetIsNotFatal(t *testing.T) {
	// Upstream gvisorbinaries.VerifyMatchingRelease treats an unset env var
	// as "should only happen when sidecars are launched by hand" and warns
	// rather than fails; failing closed here would only make manual/local
	// testing harder, without making a real runsc/gofer skew any less
	// detectable (runsc always sets this var for a real sidecar).
	if err := checkGVisorRelease("", discardLogger()); err != nil {
		t.Errorf("checkGVisorRelease(\"\") = %v, want nil (unset is a warning, not a failure)", err)
	}
}

func TestCheckGVisorReleaseSkipForms(t *testing.T) {
	for _, val := range []string{
		"SKIP",
		"SKIP:" + gvisorRelease,
		"SKIP:some-other-release",
		"TESTONLY_SKIP",
		"TESTONLY_SKIP:" + gvisorRelease,
		"TESTONLY_SKIP:some-other-release",
	} {
		t.Run(val, func(t *testing.T) {
			if err := checkGVisorRelease(val, discardLogger()); err != nil {
				t.Errorf("checkGVisorRelease(%q) = %v, want nil (enforcement explicitly skipped)", val, err)
			}
		})
	}
}

func TestCheckGVisorReleaseSkipPrefixDoesNotMatchANamedReleaseCalledSkip(t *testing.T) {
	// "SKIPsomething" (no colon) is not the "SKIP" token at all - it's just
	// an (extremely unlikely, but not impossible) release name runsc could
	// in principle pass, and must be enforced like any other exact value.
	err := checkGVisorRelease("SKIPPED-BY-ACCIDENT", discardLogger())
	if err == nil {
		t.Fatal("checkGVisorRelease treated \"SKIPPED-BY-ACCIDENT\" as a skip token, want a hard mismatch error")
	}
}
