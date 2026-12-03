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
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// subcommandToken is the argv token runsc inserts to separate its own global
// flags from the checkpointgofer subcommand's flags. See
// maybeStartCheckpointGoferAndGetSocket in runsc/sandbox/sandbox.go (gVisor
// release-20261102.0): argv is
//
//	runsc-checkpointgofer <runsc global flags...> [--log-fd=N] [--debug-log-fd=M] checkpointgofer -sock-fd=3 -gcs-opts-fd=4 -allow-checkpoint-reads
const subcommandToken = "checkpointgofer"

// globalFlags holds the handful of leading, runsc-global flags that
// ate-checkpointgofer actually cares about. Every other leading flag is
// ignored: runsc's global flag set (conf.ToFlags()) is large, version-skewed
// across gVisor releases, and none of it is relevant to a gofer that never
// touches the filesystem checkpoint path or storage credentials.
type globalFlags struct {
	// logFD is the host FD runsc wants general logs written to, or -1 if
	// runsc did not pass --log-fd.
	logFD int
	// debugLogFD is the host FD runsc wants debug-level logs written to, or
	// -1 if runsc did not pass --debug-log-fd. ate-checkpointgofer does not
	// currently distinguish debug verbosity from normal logging (it has very
	// little to log), so this is parsed only so that argv parsing recognizes
	// and accepts the flag; see README.md.
	debugLogFD int
}

// goferFlags holds the checkpointgofer subcommand's own flags, following
// runsc/checkpointgofer/main.go's checkpointGoferCmd.SetFlags exactly so that
// ate-checkpointgofer accepts precisely the argv runsc constructs for an
// upstream checkpoint gofer.
type goferFlags struct {
	allowCheckpointReads    bool
	allowCheckpointWrites   bool
	allowFSCheckpointReads  bool
	allowFSCheckpointWrites bool
	sockFD                  int
	gcsOptsFD               int
}

// parseArgv splits args (os.Args[1:]) into the leading global flags it
// understands and the checkpointgofer subcommand's own flags, then parses
// the latter. It is robust to arbitrary, unrecognized leading flags: it scans
// for --log-fd/--debug-log-fd (in either single- or double-dash spelling)
// among the leading arguments, and otherwise only requires that the literal
// token "checkpointgofer" appear somewhere in argv to mark the start of the
// subcommand's own flags.
func parseArgv(args []string) (globalFlags, goferFlags, error) {
	var gf globalFlags
	gf.logFD = -1
	gf.debugLogFD = -1

	idx := -1
	for i, a := range args {
		if a == subcommandToken {
			idx = i
			break
		}
		if fd, ok := parseFDFlag(a, "log-fd"); ok {
			gf.logFD = fd
		}
		if fd, ok := parseFDFlag(a, "debug-log-fd"); ok {
			gf.debugLogFD = fd
		}
	}
	if idx < 0 {
		return gf, goferFlags{}, fmt.Errorf("argv does not contain the %q subcommand token: %q", subcommandToken, args)
	}

	cf, err := parseGoferFlags(args[idx+1:])
	if err != nil {
		return gf, goferFlags{}, err
	}
	return gf, cf, nil
}

// parseFDFlag reports whether arg is "-name=N" or "--name=N" for a
// non-negative integer N, in which case it returns N and true.
func parseFDFlag(arg, name string) (int, bool) {
	for _, prefix := range [...]string{"--" + name + "=", "-" + name + "="} {
		rest, ok := strings.CutPrefix(arg, prefix)
		if !ok {
			continue
		}
		fd, err := strconv.Atoi(rest)
		if err != nil || fd < 0 {
			return -1, false
		}
		return fd, true
	}
	return -1, false
}

// parseGoferFlags parses the checkpointgofer subcommand's own flags (i.e.
// argv after the "checkpointgofer" token) and validates the security
// invariants from spec section 4 / design doc S5: reads must be requested,
// and ate-checkpointgofer must refuse any write mode or filesystem-checkpoint
// mode, since it implements neither and doing otherwise would silently
// downgrade a "read-only, least-privilege" gofer into one trusted with
// capabilities it was never audited for.
func parseGoferFlags(args []string) (goferFlags, error) {
	fs := flag.NewFlagSet(subcommandToken, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cf goferFlags
	fs.BoolVar(&cf.allowCheckpointReads, "allow-checkpoint-reads", false, "enable reading checkpoint files")
	fs.BoolVar(&cf.allowCheckpointWrites, "allow-checkpoint-writes", false, "enable writing checkpoint files")
	fs.BoolVar(&cf.allowFSCheckpointReads, "allow-fscheckpoint-reads", false, "enable reading filesystem checkpoint files")
	fs.BoolVar(&cf.allowFSCheckpointWrites, "allow-fscheckpoint-writes", false, "enable writing filesystem checkpoint files")
	fs.IntVar(&cf.sockFD, "sock-fd", -1, "FD for a Unix domain socket that is connected to the sentry")
	fs.IntVar(&cf.gcsOptsFD, "gcs-opts-fd", -1, "FD for a file containing untrusted, ignored options JSON")

	if err := fs.Parse(args); err != nil {
		return goferFlags{}, fmt.Errorf("parsing %s flags %q: %w", subcommandToken, args, err)
	}

	if err := cf.validateSecurity(); err != nil {
		return goferFlags{}, err
	}
	return cf, nil
}

// validateSecurity enforces S5 (least privilege): ate-checkpointgofer only
// ever serves read-only ranges of the three in-memory checkpoint files, so
// it must fail closed rather than silently accept a mode it does not
// implement (which could otherwise let a misconfigured runsc believe writes
// or filesystem-checkpoint reads/writes are available when they are not).
func (cf goferFlags) validateSecurity() error {
	if !cf.allowCheckpointReads {
		return errors.New("-allow-checkpoint-reads is required: ate-checkpointgofer only ever serves checkpoint reads")
	}
	if cf.allowCheckpointWrites {
		return errors.New("refusing to start: -allow-checkpoint-writes is not supported by ate-checkpointgofer (read-only by design, S5)")
	}
	if cf.allowFSCheckpointReads {
		return errors.New("refusing to start: -allow-fscheckpoint-reads is not supported by ate-checkpointgofer (no filesystem-checkpoint mode)")
	}
	if cf.allowFSCheckpointWrites {
		return errors.New("refusing to start: -allow-fscheckpoint-writes is not supported by ate-checkpointgofer (no filesystem-checkpoint mode)")
	}
	if cf.sockFD < 0 {
		return errors.New("-sock-fd is required")
	}
	if cf.gcsOptsFD < 0 {
		return errors.New("-gcs-opts-fd is required")
	}
	return nil
}
