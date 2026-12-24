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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// configEnvVar is the only place ate-checkpointgofer's configuration comes
// from (spec section 4). It is read once, by parseConfig, and immediately
// unset; see run() in main.go.
const configEnvVar = "ATE_LAZY_RESTORE"

// maxConfigBytes bounds the size of the ATE_LAZY_RESTORE value before it is
// handed to the JSON decoder, so that a corrupted or hostile environment
// cannot make ate-checkpointgofer allocate an unbounded amount of memory
// decoding it (S4). The real config is a few hundred bytes; this is
// generous headroom for a handful of remote file entries.
const maxConfigBytes = 64 << 10 // 64 KiB

// maxConfigStringField bounds the length of individual string fields
// (paths, hex digests, the session id, ...) within the config, as further
// defense in depth once the overall size cap has been checked.
const maxConfigStringField = 4096

// lazyFile describes one checkpoint file that should be served from a
// remote, indexed object rather than from a local file in restore_dir, per
// spec section 1 and section 4.
type lazyFile struct {
	// Data is the remote data object name (e.g. "pages.img.zstd").
	Data string `json:"data"`
	// Index is the remote index object name (e.g. "pages.img.zidx").
	Index string `json:"index"`
	// IndexSHA256 is the hex-encoded SHA-256 of the index object, as
	// recorded in the manifest by atelet and threaded through
	// ateworker->env. ParseIndex verifies the index bytes against this
	// digest; it is never read from the (untrusted) shared disk (S3).
	IndexSHA256 string `json:"index_sha256"`
	// IndexSize, when positive, is the known byte length of Index so the gofer
	// can fetch it in one request instead of probing the 56-byte header first.
	IndexSize int64 `json:"index_size,omitempty"`
}

// config is the decoded contents of the ATE_LAZY_RESTORE environment
// variable (spec section 4):
//
//	{"v":1,"restore_dir":…,"socket":…,"cert_sha256":hex,
//	 "session":…,"capability":b64,"files":{"pages.img":{"data":"pages.img.zstd","index":"pages.img.zidx",
//	 "index_sha256":hex}}, "stats_path": "/run/ate-lazy/<uid>/stats.json"}
//
// Capability is sensitive (S1, S8): it must never be logged, written to
// disk anywhere other than by the caller that already holds it, or included
// in an error message. Treat it as opaque, compared only by remote.go
// (added by the integration phase) over the TLS session it authenticates.
type config struct {
	V          int                 `json:"v"`
	RestoreDir string              `json:"restore_dir"`
	Socket     string              `json:"socket,omitempty"`
	CertSHA256 string              `json:"cert_sha256,omitempty"`
	Session    string              `json:"session,omitempty"`
	Capability string              `json:"capability,omitempty"`
	Files      map[string]lazyFile `json:"files,omitempty"`
	StatsPath  string              `json:"stats_path,omitempty"`
	// Passthrough is not part of the production contract between atelet and
	// ateworker. It exists so integration tests (and operators debugging a
	// restore) can force passthrough mode - serving all three checkpoint
	// files from restore_dir - without needing a real plugin read session.
	// See README.md. Production configs never need to set it: passthrough
	// mode is already implied whenever Files is empty, which is what atelet
	// sends for any restore that isn't a lazy one.
	Passthrough bool `json:"passthrough,omitempty"`
}

// passthrough reports whether c explicitly configures test-only passthrough
// mode (serving every checkpoint file from restore_dir). An omitted files map
// without Passthrough:true is rejected by validate() rather than silently
// falling back to local reads (S7).
func (c *config) passthrough() bool {
	return c.Passthrough
}

// parseConfig decodes and validates raw (the ATE_LAZY_RESTORE value). It
// fails closed (S7): any structural problem, unknown field, or
// out-of-contract value is an error, never a partially-applied default.
func parseConfig(raw string) (*config, error) {
	if raw == "" {
		return nil, errors.New(configEnvVar + " is not set")
	}
	if len(raw) > maxConfigBytes {
		return nil, fmt.Errorf("%s is %d bytes, exceeds %d byte limit", configEnvVar, len(raw), maxConfigBytes)
	}

	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var c config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", configEnvVar, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%s has trailing data after its JSON object", configEnvVar)
	}

	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("validating %s: %w", configEnvVar, err)
	}
	return &c, nil
}

// validate checks c for internal consistency. It never includes field
// values that could be sensitive (the capability) in returned errors, and
// bounds every string field so that a malformed env var cannot be used to
// make later code (e.g. a hex.Decode or a path join) misbehave.
func (c *config) validate() error {
	if c.V != 1 {
		return fmt.Errorf("unsupported version %d (want 1)", c.V)
	}
	if err := checkStringField("restore_dir", c.RestoreDir, true); err != nil {
		return err
	}
	if !filepath.IsAbs(c.RestoreDir) {
		return errors.New("restore_dir must be an absolute path")
	}
	if c.StatsPath != "" {
		if err := checkStringField("stats_path", c.StatsPath, true); err != nil {
			return err
		}
		if !filepath.IsAbs(c.StatsPath) {
			return errors.New("stats_path must be an absolute path")
		}
	}

	if c.Passthrough {
		if len(c.Files) > 0 {
			return errors.New("passthrough cannot be combined with remote files")
		}
		return nil
	}
	if len(c.Files) == 0 {
		return errors.New("files is required when passthrough is false")
	}
	for name, lf := range c.Files {
		if err := checkStringField("files key", name, true); err != nil {
			return err
		}
		if err := checkStringField(fmt.Sprintf("files[%q].data", name), lf.Data, true); err != nil {
			return err
		}
		if err := checkStringField(fmt.Sprintf("files[%q].index", name), lf.Index, true); err != nil {
			return err
		}
		if err := checkSHA256Hex(fmt.Sprintf("files[%q].index_sha256", name), lf.IndexSHA256); err != nil {
			return err
		}
		if lf.IndexSize < 0 || lf.IndexSize > lazysnapshot.MaxIndexBytes {
			return fmt.Errorf("files[%q].index_size %d out of range", name, lf.IndexSize)
		}
	}
	if err := checkStringField("socket", c.Socket, true); err != nil {
		return err
	}
	if err := checkSHA256Hex("cert_sha256", c.CertSHA256); err != nil {
		return err
	}
	if err := checkStringField("session", c.Session, true); err != nil {
		return err
	}
	if err := checkStringField("capability", c.Capability, true); err != nil {
		return err
	}
	if _, err := decodeCapability(c.Capability); err != nil {
		// Deliberately do not include the value: capability is
		// sensitive even when malformed (S1, S8).
		return fmt.Errorf("capability is not valid base64url: %w", err)
	}
	return nil
}

// checkStringField bounds and, if required, requires non-emptiness of a
// config string field, naming it in the error (but never echoing a
// sensitive value - callers must not pass sensitive values to this
// function's name parameter in a way that reveals them, and never pass a
// sensitive value as field itself).
func checkStringField(name, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if len(value) > maxConfigStringField {
		return fmt.Errorf("%s is %d bytes, exceeds %d byte limit", name, len(value), maxConfigStringField)
	}
	return nil
}

// checkSHA256Hex validates that value is exactly a lowercase- or
// uppercase-hex-encoded SHA-256 digest (32 bytes, 64 hex characters).
func checkSHA256Hex(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(value) != 64 {
		return fmt.Errorf("%s must be 64 hex characters (32-byte SHA-256), got %d characters", name, len(value))
	}
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("%s is not valid hex: %w", name, err)
	}
	return nil
}

// decodeCapability decodes the base64url-encoded capability field without
// ever formatting the raw value into an error message. It accepts both
// padded and unpadded base64url, since the producer side of this contract
// (atelet/ateworker, in a different repo phase) is not pinned down to one.
func decodeCapability(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
