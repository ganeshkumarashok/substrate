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

const validIndexSHA256 = "a3f5c1d2e4b6a8c0f1e3d5b7a9c1e3f5a7c9e1f3b5d7a9c1e3f5a7c9e1f3b5d7"
const validCertSHA256 = "00112233445566778899aabbccddeeff" + "00112233445566778899aabbccddeeff"

func validPassthroughJSON() string {
	return `{"v":1,"restore_dir":"/run/ate-lazy/u/restore","passthrough":true}`
}

func validRemoteJSON() string {
	return `{"v":1,"restore_dir":"/run/ate-lazy/u/restore","socket":"/var/lib/ate/objectstore-read/read.sock",` +
		`"cert_sha256":"` + validCertSHA256 + `","session":"abc123","capability":"` + capB64() + `",` +
		`"files":{"pages.img":{"data":"pages.img.zstd","index":"pages.img.zidx","index_sha256":"` + validIndexSHA256 + `"}},` +
		`"stats_path":"/run/ate-lazy/u/stats.json"}`
}

func capB64() string {
	// 32 bytes, base64url, unpadded.
	return "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
}

func TestParseConfigRejectsEmptyFilesWithoutExplicitPassthrough(t *testing.T) {
	raw := `{"v":1,"restore_dir":"/run/ate-lazy/u/restore"}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with empty files and passthrough=false, want fail-closed error (S7)")
	}
}

func TestParseConfigRejectsPassthroughCombinedWithFiles(t *testing.T) {
	raw := `{"v":1,"restore_dir":"/tmp/x","passthrough":true,"files":{"pages.img":{"data":"pages.img.zstd","index":"pages.img.zidx","index_sha256":"` + validIndexSHA256 + `"}}}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with passthrough=true and remote files, want error")
	}
}

func TestParseConfigExplicitPassthroughFlag(t *testing.T) {
	raw := `{"v":1,"restore_dir":"/tmp/x","passthrough":true}`
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !cfg.passthrough() {
		t.Errorf("passthrough() = false, want true")
	}
}

func TestParseConfigRemote(t *testing.T) {
	cfg, err := parseConfig(validRemoteJSON())
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.passthrough() {
		t.Errorf("passthrough() = true, want false (files configured)")
	}
	lf, ok := cfg.Files["pages.img"]
	if !ok {
		t.Fatalf("Files[pages.img] missing")
	}
	if lf.Data != "pages.img.zstd" || lf.Index != "pages.img.zidx" {
		t.Errorf("lf = %+v", lf)
	}
}

func TestParseConfigMissing(t *testing.T) {
	if _, err := parseConfig(""); err == nil {
		t.Fatal("parseConfig(\"\") succeeded, want error")
	}
}

func TestParseConfigOversized(t *testing.T) {
	huge := `{"v":1,"restore_dir":"` + strings.Repeat("a", maxConfigBytes+1) + `"}`
	_, err := parseConfig(huge)
	if err == nil {
		t.Fatal("parseConfig succeeded on an oversized value, want error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error = %v, want size-limit message", err)
	}
}

func TestParseConfigRejectsUnknownFields(t *testing.T) {
	raw := `{"v":1,"restore_dir":"/tmp/x","totally_made_up_field":true}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with an unknown field, want error (DisallowUnknownFields)")
	}
}

func TestParseConfigRejectsTrailingData(t *testing.T) {
	raw := validPassthroughJSON() + `{"v":1,"restore_dir":"/tmp/evil"}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with trailing JSON, want error")
	}
}

func TestParseConfigRejectsBadJSON(t *testing.T) {
	for _, raw := range []string{
		`not json at all`,
		`{"v":1,"restore_dir":`,
		`[]`,
		`null`,
	} {
		if _, err := parseConfig(raw); err == nil {
			t.Errorf("parseConfig(%q) succeeded, want error", raw)
		}
	}
}

func TestParseConfigRejectsWrongVersion(t *testing.T) {
	raw := `{"v":2,"restore_dir":"/tmp/x"}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with v=2, want error")
	}
}

func TestParseConfigRequiresAbsoluteRestoreDir(t *testing.T) {
	raw := `{"v":1,"restore_dir":"relative/path"}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with a relative restore_dir, want error")
	}
}

func TestParseConfigRequiresAbsoluteStatsPath(t *testing.T) {
	raw := `{"v":1,"restore_dir":"/tmp/x","stats_path":"relative/stats.json"}`
	if _, err := parseConfig(raw); err == nil {
		t.Fatal("parseConfig succeeded with a relative stats_path, want error")
	}
}

func TestParseConfigRejectsMissingRemoteFields(t *testing.T) {
	base := map[string]string{
		"socket":      `"socket":"/s"`,
		"cert_sha256": `"cert_sha256":"` + validCertSHA256 + `"`,
		"session":     `"session":"abc"`,
		"capability":  `"capability":"` + capB64() + `"`,
	}
	filesPart := `"files":{"pages.img":{"data":"pages.img.zstd","index":"pages.img.zidx","index_sha256":"` + validIndexSHA256 + `"}}`
	for omit := range base {
		t.Run("missing_"+omit, func(t *testing.T) {
			var parts []string
			for k, v := range base {
				if k == omit {
					continue
				}
				parts = append(parts, v)
			}
			parts = append(parts, filesPart)
			raw := `{"v":1,"restore_dir":"/tmp/x",` + strings.Join(parts, ",") + `}`
			if _, err := parseConfig(raw); err == nil {
				t.Fatalf("parseConfig succeeded while missing %q, want error", omit)
			}
		})
	}
}

func TestParseConfigRejectsBadDigestShape(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"short cert_sha256", `{"v":1,"restore_dir":"/tmp/x","socket":"/s","cert_sha256":"abcd","session":"s","capability":"` + capB64() + `","files":{"pages.img":{"data":"d","index":"i","index_sha256":"` + validIndexSHA256 + `"}}}`},
		{"non-hex cert_sha256", `{"v":1,"restore_dir":"/tmp/x","socket":"/s","cert_sha256":"zz` + validCertSHA256[2:] + `","session":"s","capability":"` + capB64() + `","files":{"pages.img":{"data":"d","index":"i","index_sha256":"` + validIndexSHA256 + `"}}}`},
		{"bad capability base64", `{"v":1,"restore_dir":"/tmp/x","socket":"/s","cert_sha256":"` + validCertSHA256 + `","session":"s","capability":"not base64!!","files":{"pages.img":{"data":"d","index":"i","index_sha256":"` + validIndexSHA256 + `"}}}`},
		{"short index_sha256", `{"v":1,"restore_dir":"/tmp/x","socket":"/s","cert_sha256":"` + validCertSHA256 + `","session":"s","capability":"` + capB64() + `","files":{"pages.img":{"data":"d","index":"i","index_sha256":"abcd"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfig(tc.raw); err == nil {
				t.Fatalf("parseConfig succeeded, want error")
			}
		})
	}
}

func TestParseConfigErrorsNeverIncludeCapability(t *testing.T) {
	const secret = "th1s is not@base64!!"
	raw := `{"v":1,"restore_dir":"/tmp/x","socket":"/s","cert_sha256":"` + validCertSHA256 +
		`","session":"s","capability":"` + secret + `","files":{"pages.img":{"data":"d","index":"i","index_sha256":"` + validIndexSHA256 + `"}}}`
	_, err := parseConfig(raw)
	if err == nil {
		t.Fatal("parseConfig succeeded with an invalid-base64 capability, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error message leaked the capability value: %v", err)
	}
}
