//go:build linux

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

// This file is ate-checkpointgofer's end-to-end test: it drives goferServer
// exactly the way the real sentry does, through gVisor's own stateipc wire
// protocol (urpc over a Unix socketpair), using gVisor's own
// stateipc.NewAsyncFileClient as the client - the same code runsc/boot's
// getRestoreReadersForCheckpointGofer uses. This is deliberately not a
// reimplementation or a mock of that protocol: a bug in how goferServer's
// stateio.AsyncReader implementations interact with stateipc.AsyncFileServer
// would otherwise only show up against a real runsc.
package main

import (
	"bytes"
	"context"
	"math/bits"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

// startE2EServer wires srv up behind a real stateipc.AsyncFileServer/urpc
// server, serving on one end of a socketpair, and returns the other end
// wrapped in gVisor's own stateipc.AsyncFileClient - i.e. exactly what the
// sentry would have on the other side of fd 3.
func startE2EServer(t *testing.T, srv *goferServer) *stateipc.AsyncFileClient {
	t.Helper()
	afs, err := stateipc.NewAsyncFileServer(srv)
	if err != nil {
		t.Fatalf("NewAsyncFileServer: %v", err)
	}
	usrv := urpc.NewServer()
	usrv.Register(afs)

	clientSock, serverSock, err := unet.SocketPair(false /* packet */)
	if err != nil {
		t.Fatalf("SocketPair: %v", err)
	}
	client, err := stateipc.NewAsyncFileClient(urpc.NewClient(clientSock))
	if err != nil {
		t.Fatalf("NewAsyncFileClient: %v", err)
	}
	usrv.StartHandling(serverSock)
	t.Cleanup(client.DecRef)
	t.Cleanup(func() { usrv.Stop(0) })
	return client
}

// clientReadAll reads size bytes starting at offset 0 from ar (as obtained
// from client.OpenRead), chunked at chunkSize, using up to parallel
// in-flight reads - mirroring the pattern runsc's own stateipc tests and the
// sentry's page loader use (bits.TrailingZeros32 over a free-slot bitmask).
func clientReadAll(t *testing.T, ar stateio.AsyncReader, size, chunkSize, parallel int) []byte {
	t.Helper()
	memfd, buf, err := stateio.CreateMappedMemoryFD(t.Name(), size)
	if err != nil {
		t.Fatalf("CreateMappedMemoryFD: %v", err)
	}
	defer unix.Close(int(memfd))
	defer unix.Munmap(buf)

	df, err := ar.RegisterDestinationFD(memfd, uint64(size), nil)
	if err != nil {
		t.Fatalf("RegisterDestinationFD: %v", err)
	}

	if parallel > 32 {
		parallel = 32
	}
	full := uint32(1)<<uint(parallel) - 1
	ids := uint32(0)
	off := 0
	done := 0
	var cs []stateio.Completion
	for done < size {
		for ids != full && off < size {
			id := bits.TrailingZeros32(full &^ ids)
			n := chunkSize
			if off+n > size {
				n = size - off
			}
			ids |= uint32(1) << id
			ar.AddRead(id, int64(off), df, memmap.FileRange{Start: uint64(off), End: uint64(off + n)}, buf[off:off+n])
			off += n
		}
		var err error
		cs, err = ar.Wait(cs[:0], 1)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		for _, c := range cs {
			if c.Err != nil {
				t.Fatalf("completion error: %v", c.Err)
			}
			ids &^= uint32(1) << c.ID
			done += int(c.N)
		}
	}
	out := make([]byte, size)
	copy(out, buf)
	return out
}

func TestEndToEndPassthrough(t *testing.T) {
	dir := t.TempDir()
	contents := map[string][]byte{
		checkpointfiles.StateFileName:         []byte("end-to-end checkpoint.img"),
		checkpointfiles.PagesMetadataFileName: []byte("end-to-end pages_meta.img"),
		checkpointfiles.PagesFileName:         bytes.Repeat([]byte("ABCDEFGH"), 4096), // 32 KiB
	}
	for name, content := range contents {
		writeRestoreFile(t, dir, name, content)
	}

	srv := newTestServer(t, passthroughConfig(dir))
	client := startE2EServer(t, srv)

	for name, want := range contents {
		ar, err := client.OpenRead(name)
		if err != nil {
			t.Fatalf("client.OpenRead(%q): %v", name, err)
		}
		got := clientReadAll(t, ar, len(want), 4096, 8)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: content mismatch (got %d bytes, want %d)", name, len(got), len(want))
		}
		if err := ar.Close(); err != nil {
			t.Errorf("%s: Close: %v", name, err)
		}
	}
}

func TestEndToEndUnknownFileRefused(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	srv := newTestServer(t, passthroughConfig(dir))
	client := startE2EServer(t, srv)

	if _, err := client.OpenRead("not-a-real-checkpoint-file"); err == nil {
		t.Fatal("client.OpenRead of an unknown name succeeded over the wire, want error")
	}
}

func TestEndToEndOpenWriteRefused(t *testing.T) {
	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("x"))
	srv := newTestServer(t, passthroughConfig(dir))
	client := startE2EServer(t, srv)

	if _, err := client.OpenWrite(checkpointfiles.StateFileName); err == nil {
		t.Fatal("client.OpenWrite succeeded over the wire, want refusal (S5)")
	}
}

func TestEndToEndRemotePagesFile(t *testing.T) {
	orig := newRemoteFile
	t.Cleanup(func() { newRemoteFile = orig })
	want := bytes.Repeat([]byte("remote-over-the-wire-"), 500)
	fake := &fakeRemoteFile{data: want}
	newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
		return fake, nil
	}

	dir := t.TempDir()
	writeRestoreFile(t, dir, checkpointfiles.StateFileName, []byte("checkpoint"))
	writeRestoreFile(t, dir, checkpointfiles.PagesMetadataFileName, []byte("meta"))
	cfg := &config{
		V:          1,
		RestoreDir: dir,
		Socket:     "/var/lib/ate/objectstore-read/read.sock",
		CertSHA256: validCertSHA256,
		Session:    "sess-e2e",
		Capability: capB64(),
		Files: map[string]lazyFile{
			checkpointfiles.PagesFileName: {Data: "pages.img.zstd", Index: "pages.img.zidx", IndexSHA256: validIndexSHA256},
		},
	}
	srv := newTestServer(t, cfg)
	client := startE2EServer(t, srv)

	ar, err := client.OpenRead(checkpointfiles.PagesFileName)
	if err != nil {
		t.Fatalf("client.OpenRead(pages.img): %v", err)
	}
	got := clientReadAll(t, ar, len(want), 4096, 8)
	if !bytes.Equal(got, want) {
		t.Errorf("remote content mismatch over the wire (got %d bytes, want %d)", len(got), len(want))
	}
	ar.Close()
}
