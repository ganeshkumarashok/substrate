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
	"strings"
	"testing"
)

// realisticRunscArgv returns a representative argv tail (after argv[0])
// like the one maybeStartCheckpointGoferAndGetSocket in runsc's
// runsc/sandbox/sandbox.go constructs: a long list of runsc global flags
// (conf.ToFlags()), optionally --log-fd/--debug-log-fd, then the
// "checkpointgofer" subcommand and its own flags.
func realisticRunscArgv(extra ...string) []string {
	args := []string{
		"--root=/run/containerd/runsc",
		"--log-format=json",
		"--debug=false",
		"--panic-signal=-1",
		"--network=sandbox",
		"--file-access=exclusive",
		"--overlay2=root:self",
		"--profile-block=",
		"--platform=systrap",
		"--TESTONLY-unsafe-nonroot=false",
		"--host-uds=none",
		"--host-fifo=none",
	}
	args = append(args, extra...)
	args = append(args, "checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads")
	return args
}

func TestParseArgvRealistic(t *testing.T) {
	gf, cf, err := parseArgv(realisticRunscArgv())
	if err != nil {
		t.Fatalf("parseArgv: %v", err)
	}
	if gf.logFD != -1 || gf.debugLogFD != -1 {
		t.Errorf("globalFlags = %+v, want both fds -1", gf)
	}
	if !cf.allowCheckpointReads {
		t.Errorf("allowCheckpointReads = false, want true")
	}
	if cf.sockFD != 3 {
		t.Errorf("sockFD = %d, want 3", cf.sockFD)
	}
	if cf.gcsOptsFD != 4 {
		t.Errorf("gcsOptsFD = %d, want 4", cf.gcsOptsFD)
	}
}

func TestParseArgvLogFDs(t *testing.T) {
	for _, tc := range []struct {
		name           string
		extra          []string
		wantLogFD      int
		wantDebugLogFD int
	}{
		{"none", nil, -1, -1},
		{"log only, double dash", []string{"--log-fd=5"}, 5, -1},
		{"log only, single dash", []string{"-log-fd=5"}, 5, -1},
		{"both", []string{"--log-fd=5", "--debug-log-fd=6"}, 5, 6},
		{"debug only", []string{"--debug-log-fd=7"}, -1, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gf, _, err := parseArgv(realisticRunscArgv(tc.extra...))
			if err != nil {
				t.Fatalf("parseArgv: %v", err)
			}
			if gf.logFD != tc.wantLogFD {
				t.Errorf("logFD = %d, want %d", gf.logFD, tc.wantLogFD)
			}
			if gf.debugLogFD != tc.wantDebugLogFD {
				t.Errorf("debugLogFD = %d, want %d", gf.debugLogFD, tc.wantDebugLogFD)
			}
		})
	}
}

func TestParseArgvIgnoresUnknownGlobalFlags(t *testing.T) {
	// A future gVisor release could add any number of new global flags;
	// ate-checkpointgofer must not need to know about them.
	args := realisticRunscArgv("--some-brand-new-flag=value", "--another=1", "-x")
	_, cf, err := parseArgv(args)
	if err != nil {
		t.Fatalf("parseArgv: %v", err)
	}
	if !cf.allowCheckpointReads {
		t.Errorf("allowCheckpointReads = false, want true")
	}
}

func TestParseArgvMissingSubcommandToken(t *testing.T) {
	_, _, err := parseArgv([]string{"--root=/foo", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads"})
	if err == nil {
		t.Fatal("parseArgv succeeded, want error (missing \"checkpointgofer\" token)")
	}
}

func TestParseArgvEmpty(t *testing.T) {
	_, _, err := parseArgv(nil)
	if err == nil {
		t.Fatal("parseArgv succeeded on empty argv, want error")
	}
}

func TestParseArgvRequiresCheckpointReads(t *testing.T) {
	_, _, err := parseArgv([]string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4"})
	if err == nil {
		t.Fatal("parseArgv succeeded without -allow-checkpoint-reads, want error")
	}
	if !strings.Contains(err.Error(), "allow-checkpoint-reads") {
		t.Errorf("error = %v, want mention of -allow-checkpoint-reads", err)
	}
}

func TestParseArgvRefusesWritesAndFSCheckpoint(t *testing.T) {
	for _, flag := range []string{
		"-allow-checkpoint-writes",
		"-allow-fscheckpoint-reads",
		"-allow-fscheckpoint-writes",
	} {
		t.Run(flag, func(t *testing.T) {
			args := []string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads", flag}
			_, _, err := parseArgv(args)
			if err == nil {
				t.Fatalf("parseArgv succeeded with %s set, want refusal", flag)
			}
		})
	}
}

func TestParseArgvRefusesWritesEvenWithReads(t *testing.T) {
	// Belt and suspenders: writes must be refused even if reads are also
	// requested (i.e. it's not just "exactly one mode is set" logic).
	args := []string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4",
		"-allow-checkpoint-reads", "-allow-checkpoint-writes"}
	_, _, err := parseArgv(args)
	if err == nil {
		t.Fatal("parseArgv succeeded with both reads and writes set, want refusal")
	}
}

func TestParseArgvRequiresFDs(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing sock-fd", []string{"checkpointgofer", "-gcs-opts-fd=4", "-allow-checkpoint-reads"}},
		{"missing gcs-opts-fd", []string{"checkpointgofer", "-sock-fd=3", "-allow-checkpoint-reads"}},
		{"negative sock-fd", []string{"checkpointgofer", "-sock-fd=-1", "-gcs-opts-fd=4", "-allow-checkpoint-reads"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseArgv(tc.args)
			if err == nil {
				t.Fatalf("parseArgv succeeded, want error for %s", tc.name)
			}
		})
	}
}

func TestParseArgvRejectsUnknownSubcommandFlag(t *testing.T) {
	args := []string{"checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads", "-some-new-flag=1"}
	_, _, err := parseArgv(args)
	if err == nil {
		t.Fatal("parseArgv succeeded with an unknown checkpointgofer flag, want error")
	}
}

func TestParseArgvCheckpointgoferAsFlagValueIsNotTheToken(t *testing.T) {
	// A global flag's value happening to equal "checkpointgofer" must not be
	// mistaken for the subcommand token, since runsc always passes global
	// flags as single "--flag=value" tokens (never "--flag value").
	args := []string{"--root=checkpointgofer", "checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4", "-allow-checkpoint-reads"}
	_, cf, err := parseArgv(args)
	if err != nil {
		t.Fatalf("parseArgv: %v", err)
	}
	if cf.sockFD != 3 {
		t.Errorf("sockFD = %d, want 3", cf.sockFD)
	}
}
