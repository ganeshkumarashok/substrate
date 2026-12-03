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
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeRemoteFile is a trivial in-memory remoteFile, standing in for the
// integration phase's pkg/lazysnapshot-backed implementation. It is also
// used (via newRemoteFile substitution) by server_test.go's end-to-end test
// of the remote path, since this unit does not implement real remote
// fetching (see remote.go).
type fakeRemoteFile struct {
	data   []byte
	closed bool
}

func (f *fakeRemoteFile) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(f.data).ReadAt(p, off)
}

func (f *fakeRemoteFile) Size() int64 { return int64(len(f.data)) }

func (f *fakeRemoteFile) Close() error {
	f.closed = true
	return nil
}

var _ remoteFile = (*fakeRemoteFile)(nil)

func TestNewRemoteFileDefaultFailsClosed(t *testing.T) {
	rf, err := newRemoteFile(context.Background(), remoteFileConfig{Name: "pages.img"})
	if err == nil {
		t.Fatal("default newRemoteFile succeeded, want error (S7: fail closed, remote mode is a seam in this unit)")
	}
	if rf != nil {
		t.Errorf("default newRemoteFile returned non-nil remoteFile alongside an error")
	}
	if !strings.Contains(err.Error(), "pages.img") {
		t.Errorf("error = %v, want it to name the requested file", err)
	}
}

func TestNewRemoteFileDefaultNeverLeaksCapability(t *testing.T) {
	const secretMarker = "do-not-leak-this-capability"
	_, err := newRemoteFile(context.Background(), remoteFileConfig{
		Name:       "pages.img",
		Capability: []byte(secretMarker),
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("error leaked the capability: %v", err)
	}
}

func TestRemoteFileSeamSubstitution(t *testing.T) {
	// Demonstrates the contract the integration phase relies on: tests (and
	// eventually remote.go's own production constructor) can swap
	// newRemoteFile for the duration of a test and restore it afterwards.
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })

	want := []byte("hello world, this is a fake remote pages.img")
	fake := &fakeRemoteFile{data: want}
	var gotCfg remoteFileConfig
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		gotCfg = cfg
		return fake, nil
	}

	rf, err := newRemoteFile(context.Background(), remoteFileConfig{Name: "pages.img", DataObject: "pages.img.zstd"})
	if err != nil {
		t.Fatalf("newRemoteFile: %v", err)
	}
	if gotCfg.Name != "pages.img" || gotCfg.DataObject != "pages.img.zstd" {
		t.Errorf("config not passed through: %+v", gotCfg)
	}
	if rf.Size() != int64(len(want)) {
		t.Errorf("Size() = %d, want %d", rf.Size(), len(want))
	}
	got := make([]byte, len(want))
	if _, err := rf.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ReadAt = %q, want %q", got, want)
	}
	if err := rf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !fake.closed {
		t.Errorf("Close did not mark the fake closed")
	}
}

func TestRemoteFileSeamPropagatesConstructorError(t *testing.T) {
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })
	wantErr := errors.New("plugin unreachable")
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		return nil, wantErr
	}
	_, err := newRemoteFile(context.Background(), remoteFileConfig{Name: "pages.img"})
	if !errors.Is(err, wantErr) {
		t.Errorf("err = %v, want %v", err, wantErr)
	}
}
