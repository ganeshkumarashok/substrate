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

import "testing"

// FuzzParseConfig fuzzes ATE_LAZY_RESTORE decoding.
//
// Design doc section 7.5 ("untrusted-input discipline") requires a fuzz
// target for every parser that sees bytes from a socket, a bucket, or a
// peer; ATE_LAZY_RESTORE comes from ateworker through the environment, which
// the design's threat model treats as trusted (ateworker already holds the
// actor's JWT and other sensitive material - see design doc section 7.2).
// This fuzz target exists anyway, as defense in depth for a parser that sits
// right next to this unit's security boundary: it must never panic or hang
// no matter what bytes it is given, since a future caller of parseConfig (or
// a bug that lets a less-trusted path reach it) should not get a crash or a
// hang instead of a clean error.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(validPassthroughJSON()))
	f.Add([]byte(validRemoteJSON()))
	f.Add([]byte(`{"v":1,"restore_dir":"/tmp/x","passthrough":true}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"v":1,"restore_dir":"/tmp/x","files":{}}`))
	f.Add([]byte(`{"v":1.5,"restore_dir":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := parseConfig(string(data))
		if err != nil {
			if cfg != nil {
				t.Fatalf("parseConfig returned both an error and a non-nil config: err=%v cfg=%+v", err, cfg)
			}
			return
		}
		// A successfully parsed config must satisfy its own validation
		// invariants (calling validate() again must be harmless and
		// agree), and passthrough() must not panic.
		if err := cfg.validate(); err != nil {
			t.Fatalf("parseConfig succeeded but re-validating failed: %v (cfg=%+v)", err, cfg)
		}
		_ = cfg.passthrough()
	})
}
