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
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func TestStatsRecorderSnapshot(t *testing.T) {
	r := newStatsRecorder()
	r.recordOpen("checkpoint.img", true, 1234)
	r.recordOpen("pages.img", false, 5678)
	r.recordOpenErr("pages_meta.img", true, errors.New("boom"))

	snap := r.snapshot(false)
	if len(snap.Files) != 3 {
		t.Fatalf("len(Files) = %d, want 3", len(snap.Files))
	}
	if got := snap.Files["checkpoint.img"]; !got.Opened || got.Source != "local" || got.SizeBytes != 1234 {
		t.Errorf("checkpoint.img stats = %+v", got)
	}
	if got := snap.Files["pages.img"]; !got.Opened || got.Source != "remote" || got.SizeBytes != 5678 {
		t.Errorf("pages.img stats = %+v", got)
	}
	if got := snap.Files["pages_meta.img"]; got.Opened || got.Error != "boom" {
		t.Errorf("pages_meta.img stats = %+v", got)
	}
	if snap.Passthrough {
		t.Errorf("Passthrough = true, want false")
	}

	// Must marshal to valid, non-empty JSON.
	b, err := snap.marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var round stats
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatalf("unmarshal round-trip: %v\n%s", err, b)
	}
	if len(round.Files) != 3 {
		t.Errorf("round-tripped len(Files) = %d, want 3", len(round.Files))
	}
}

func TestStatsRecorderConcurrent(t *testing.T) {
	r := newStatsRecorder()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				r.recordOpen("pages.img", true, int64(i))
			} else {
				r.recordOpenErr("pages.img", true, errors.New("err"))
			}
		}(i)
	}
	wg.Wait()
	_ = r.snapshot(true) // must not race or panic
}
