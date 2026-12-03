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

// Package objectstoreplugin implements the object-store plugin API on GCS or S3
// object storage, using the plugin's own credentials.
//
// Snapshot files are stored as zstd-compressed objects named <file>.zstd
// under the snapshot URI, except the manifest, which is stored as is. This is
// the layout atelet has always written, so snapshots taken before the plugin
// existed stay readable.
package objectstoreplugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"go.ate.dev/substrate/api/objectstore/v1"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/pkg/objectstorage"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// This plugin stores each file as <name>.zstd, except manifestFile, which it
// stores as-is so that snapshots written before atelet used this plugin stay
// readable. A file also named in UploadSnapshotRequest.index_files
// additionally gets a <name>.zidx object (indexSuffix): the frame index
// objectstorage.SendFileIndexed builds alongside it, uploaded uncompressed
// (lazy-restore/impl/spec.md §1, §3.1).
const (
	manifestFile = "manifest.json"
	indexSuffix  = ".zidx"
)

// NodePlugin serves NodeProvider on an object storage client.
type NodePlugin struct {
	objectstore.UnimplementedNodeProviderServer

	// creds supplies the client each transfer runs with.
	creds    Credentials
	uploader *objectstorage.Uploader
	// root confines every local path a caller names.
	root string

	// sessions holds every open lazy-restore read session. It exists even
	// when the read server is disabled (readSocketPath == ""); it is simply
	// never populated in that case, since OpenReadSession refuses with
	// Unimplemented first.
	sessions *sessionTable
	// readSocketPath and readServerCertSHA256 are what OpenReadSession hands
	// back for a caller to reach the read server (readserver.go) this plugin
	// runs next to, set by WithReadServer. Empty readSocketPath means no read
	// server is configured, and OpenReadSession returns Unimplemented, the
	// same signal an older plugin without the RPC at all gives.
	readSocketPath       string
	readServerCertSHA256 [32]byte

	// lazyFrameSize is the frame size UploadSnapshot asks
	// objectstorage.SendFileIndexed to cut for any file named in
	// index_files, set by WithLazyFrameSize. Zero (the default) leaves
	// SendFileIndexed's own default (1 MiB) in place.
	lazyFrameSize int64
}

// NewNodePlugin returns a NodePlugin that reads and writes local files only
// below root. All upload requests share uploadMemory bytes of reservations for
// compression and backend buffers. client is the pod's own storage client,
// GCS or S3 as the environment selected. It sizes that budget and serves
// every transfer unless WithCredentials supplies a per-actor one.
func NewNodePlugin(client objectstorage.ObjectStorage, root string, uploadMemory int64, opts ...NodeOption) (*NodePlugin, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("root %q is not an absolute path", root)
	}
	uploader, err := objectstorage.NewUploader(client, uploadMemory)
	if err != nil {
		return nil, err
	}
	p := &NodePlugin{creds: Ambient(client), uploader: uploader, root: filepath.Clean(root), sessions: newSessionTable()}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

// NodeOption configures a NodePlugin.
type NodeOption func(*NodePlugin)

// WithCredentials makes transfers run with the client creds supplies for the
// actor JWT each request carries, instead of the ambient client.
func WithCredentials(creds Credentials) NodeOption {
	return func(p *NodePlugin) { p.creds = creds }
}

// WithReadServer enables OpenReadSession, advertising socketPath and
// certSHA256 (the read server's current TLS leaf certificate digest) to every
// caller. The read server itself (readserver.go) is a separate component the
// caller runs and stops on the same socketPath; this option only lets
// NodePlugin hand out sessions it will serve.
func WithReadServer(socketPath string, certSHA256 [32]byte) NodeOption {
	return func(p *NodePlugin) {
		p.readSocketPath = socketPath
		p.readServerCertSHA256 = certSHA256
	}
}

// WithLazyFrameSize sets the zstd frame size UploadSnapshot asks
// objectstorage.SendFileIndexed to cut when building a `<file>.zidx` index
// (spec §1: default 1 MiB = parZstdMinChunk, smaller than the 8 MiB default
// for a non-indexed upload, because demand-fetch latency during a lazy
// restore scales with frame size). bytes <= 0 leaves SendFileIndexed's own
// default in place.
func WithLazyFrameSize(bytes int64) NodeOption {
	return func(p *NodePlugin) { p.lazyFrameSize = bytes }
}

// FetchSnapshot downloads the requested snapshot files into write_path.
func (p *NodePlugin) FetchSnapshot(ctx context.Context, req *objectstore.FetchSnapshotRequest) (*objectstore.FetchSnapshotResponse, error) {
	uri, dstDir, err := p.validate(req.GetSnapshotUri(), req.GetWritePath(), req.GetFiles())
	if err != nil {
		return nil, err
	}
	root, err := p.openDir(dstDir)
	if err != nil {
		return nil, toStatus(fmt.Errorf("while opening restore directory: %w", err))
	}
	defer root.Close()
	tr := p.begin(req.GetActorJwt())

	g, gCtx := errgroup.WithContext(ctx)
	for _, fileName := range req.GetFiles() {
		fileName := fileName
		g.Go(func() error {
			if fileName == manifestFile {
				return p.fetchManifest(gCtx, tr, uri, root)
			}
			objectURI, err := uri.ObjectURI(fileName + ".zstd")
			if err != nil {
				return fmt.Errorf("while addressing %s in GCS: %w", fileName, err)
			}
			if dir := filepath.Dir(fileName); dir != "." {
				if err := root.MkdirAll(dir, 0o700); err != nil {
					return fmt.Errorf("while creating %s in restore directory: %w", dir, err)
				}
			}
			local, err := root.OpenFile(fileName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				return fmt.Errorf("while opening %s in restore directory: %w", fileName, err)
			}
			fetchErr := tr.do(gCtx, func(client objectstorage.ObjectStorage, _ *objectstorage.Uploader) error {
				if err := truncate(local); err != nil {
					return err
				}
				return objectstorage.FetchFileFromGCSWithZstd(gCtx, client, objectURI, local)
			})
			closeErr := local.Close()
			if err := errors.Join(fetchErr, closeErr); err != nil {
				return fmt.Errorf("while downloading %s from GCS: %w", fileName, err)
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, toStatus(err)
	}
	return &objectstore.FetchSnapshotResponse{}, nil
}

// UploadSnapshot uploads the requested files from local_path into the
// snapshot. A file also named in index_files additionally gets a
// `<file>.zidx` frame index (spec §1, §3.1), uploaded after the file's own
// data object and before the manifest; its SHA-256 comes back in
// UploadSnapshotResponse.index_sha256.
func (p *NodePlugin) UploadSnapshot(ctx context.Context, req *objectstore.UploadSnapshotRequest) (*objectstore.UploadSnapshotResponse, error) {
	uri, srcDir, err := p.validate(req.GetSnapshotUri(), req.GetLocalPath(), req.GetFiles())
	if err != nil {
		return nil, err
	}
	indexFiles, err := validateIndexFiles(req.GetIndexFiles(), req.GetFiles())
	if err != nil {
		return nil, err
	}
	root, err := p.openDir(srcDir)
	if err != nil {
		return nil, toStatus(fmt.Errorf("while opening snapshot directory: %w", err))
	}
	defer root.Close()
	tr := p.begin(req.GetActorJwt())

	var (
		mu          sync.Mutex
		indexSHA256 map[string][]byte
	)
	if len(indexFiles) > 0 {
		indexSHA256 = make(map[string][]byte, len(indexFiles))
	}

	upload := func(ctx context.Context, fileName string) error {
		local, err := root.Open(fileName)
		if err != nil {
			return fmt.Errorf("while opening %s in snapshot directory: %w", fileName, err)
		}
		defer local.Close()
		info, err := local.Stat()
		if err != nil {
			return fmt.Errorf("while inspecting %s in snapshot directory: %w", fileName, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("snapshot file %s is not a regular file", fileName)
		}
		if fileName == manifestFile {
			return p.uploadManifest(ctx, tr, uri, local)
		}
		objectURI, err := uri.ObjectURI(fileName + ".zstd")
		if err != nil {
			return fmt.Errorf("while addressing %s in GCS: %w", fileName, err)
		}
		if indexFiles[fileName] {
			return p.uploadIndexed(ctx, tr, uri, fileName, objectURI, local, &mu, indexSHA256)
		}
		err = tr.do(ctx, func(_ objectstorage.ObjectStorage, uploader *objectstorage.Uploader) error {
			if err := rewind(local); err != nil {
				return err
			}
			return uploader.SendFile(ctx, objectURI, local)
		})
		if err != nil {
			return fmt.Errorf("while uploading %s to GCS: %w", fileName, err)
		}
		return nil
	}
	g, gCtx := errgroup.WithContext(ctx)
	for _, fileName := range req.GetFiles() {
		if fileName != manifestFile {
			g.Go(func() error { return upload(gCtx, fileName) })
		}
	}
	if err := g.Wait(); err != nil {
		return nil, toStatus(err)
	}
	// A manifest commits the snapshot only after every requested data file has
	// succeeded. Use ctx: errgroup cancels gCtx when Wait returns.
	if slices.Contains(req.GetFiles(), manifestFile) {
		if err := upload(ctx, manifestFile); err != nil {
			return nil, toStatus(err)
		}
	}
	return &objectstore.UploadSnapshotResponse{IndexSha256: indexSHA256}, nil
}

// uploadIndexed uploads fileName's data object, then its frame index, in a
// single transfer attempt: spec §1's order ("data object, then its index,
// then ... the manifest last") plus the retry safety SendFileIndexed's own
// doc comment calls for ("Retries must not leave an index that describes a
// different attempt's object"). Both steps run inside the same tr.do call,
// so a credential refusal retries the whole pair together with a fresh
// client, never the index alone against a data object a different attempt
// produced: SendFileIndexed's returned index always describes exactly the
// bytes that same call just put, and re-running it (because this whole
// closure ran again) simply overwrites the previous attempt's data and index
// together, with content that compresses identically for identical input
// (RPCs here are idempotent by design; see the proto doc). sha256(index) is
// recorded into indexSHA256 (guarded by mu, since UploadSnapshot uploads
// files concurrently) only once both uploads succeed.
func (p *NodePlugin) uploadIndexed(ctx context.Context, tr *transfer, uri resources.SnapshotURI, fileName, objectURI string, local *os.File, mu *sync.Mutex, indexSHA256 map[string][]byte) error {
	indexURI, err := uri.ObjectURI(fileName + indexSuffix)
	if err != nil {
		return fmt.Errorf("while addressing %s%s in GCS: %w", fileName, indexSuffix, err)
	}
	err = tr.do(ctx, func(_ objectstorage.ObjectStorage, uploader *objectstorage.Uploader) error {
		if err := rewind(local); err != nil {
			return err
		}
		index, err := uploader.SendFileIndexed(ctx, objectURI, local, p.lazyFrameSize)
		if err != nil {
			return fmt.Errorf("while uploading indexed: %w", err)
		}
		if err := uploader.Send(ctx, indexURI, bytes.NewReader(index)); err != nil {
			return fmt.Errorf("while uploading index: %w", err)
		}
		sum := sha256.Sum256(index)
		mu.Lock()
		indexSHA256[fileName] = sum[:]
		mu.Unlock()
		return nil
	})
	if err != nil {
		return fmt.Errorf("while uploading %s to GCS: %w", fileName, err)
	}
	return nil
}

// validateIndexFiles checks that indexFiles is a duplicate-free subset of
// files, excluding the manifest (which is never compressed or indexed; see
// uploadManifest), and returns it as a set for UploadSnapshot's per-file
// upload loop. An entry outside files is INVALID_ARGUMENT (spec §3.1: "A
// plugin that does not support indexing ignores this field" describes a
// plugin that does not implement index_files at all, not one that accepts a
// name the caller never asked to upload in the first place).
func validateIndexFiles(indexFiles, files []string) (map[string]bool, error) {
	if len(indexFiles) == 0 {
		return nil, nil
	}
	fileSet := make(map[string]bool, len(files))
	for _, f := range files {
		fileSet[f] = true
	}
	set := make(map[string]bool, len(indexFiles))
	for _, f := range indexFiles {
		if f == manifestFile {
			return nil, status.Errorf(codes.InvalidArgument, "index_files cannot include the manifest (%s)", manifestFile)
		}
		if !fileSet[f] {
			return nil, status.Errorf(codes.InvalidArgument, "index_files entry %q is not in files", f)
		}
		if set[f] {
			return nil, status.Errorf(codes.InvalidArgument, "index_files entry %q is duplicated", f)
		}
		set[f] = true
	}
	return set, nil
}

// fetchManifest downloads the uncompressed manifest into root.
func (p *NodePlugin) fetchManifest(ctx context.Context, tr *transfer, uri resources.SnapshotURI, root *os.Root) error {
	manifestURI, err := uri.ObjectURI(manifestFile)
	if err != nil {
		return err
	}
	var manifest []byte
	err = tr.do(ctx, func(client objectstorage.ObjectStorage, _ *objectstorage.Uploader) (err error) {
		manifest, err = objectstorage.FetchFromGCS(ctx, client, manifestURI)
		return err
	})
	if err != nil {
		return fmt.Errorf("while fetching snapshot manifest: %w", err)
	}
	if err := root.WriteFile(manifestFile, manifest, 0o600); err != nil {
		return fmt.Errorf("while writing %s in restore directory: %w", manifestFile, err)
	}
	return nil
}

// uploadManifest uploads the manifest from local uncompressed.
func (p *NodePlugin) uploadManifest(ctx context.Context, tr *transfer, uri resources.SnapshotURI, local *os.File) error {
	manifestURI, err := uri.ObjectURI(manifestFile)
	if err != nil {
		return fmt.Errorf("while addressing snapshot manifest in GCS: %w", err)
	}
	err = tr.do(ctx, func(_ objectstorage.ObjectStorage, uploader *objectstorage.Uploader) error {
		if err := rewind(local); err != nil {
			return err
		}
		return uploader.Send(ctx, manifestURI, local)
	})
	if err != nil {
		return fmt.Errorf("while uploading snapshot manifest: %w", err)
	}
	return nil
}

// rewind puts an upload's source back at its start. A request storage
// refuses may already have read the file, and the retry must send all of it
// rather than what is left.
func rewind(f *os.File) error {
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// truncate empties a download's destination, so a retry does not append to
// whatever a refused attempt wrote.
//
// It leaves an already-empty file alone. Truncating to zero is not free on ext4
// even when the file is empty: it arms auto_da_alloc's flush-on-close, so the
// Close after the download blocks until every page written since is on disk. For
// a multi-GiB memory image that is seconds on the restore critical path (4.2s for
// 4 GiB on a local NVMe disk), and the destination is always freshly created.
func truncate(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() > 0 {
		if err := f.Truncate(0); err != nil {
			return err
		}
	}
	return rewind(f)
}

// validate checks a request's snapshot URI, local directory and file names,
// returning the parsed URI and the local directory relative to p.root.
func (p *NodePlugin) validate(snapshotURI, dir string, files []string) (resources.SnapshotURI, string, error) {
	uri, err := resources.ParseSnapshotURI(snapshotURI)
	if err != nil {
		return resources.SnapshotURI{}, "", status.Error(codes.InvalidArgument, err.Error())
	}
	if !filepath.IsAbs(dir) {
		return resources.SnapshotURI{}, "", status.Errorf(codes.InvalidArgument, "local path %q is not absolute", dir)
	}
	rel, err := filepath.Rel(p.root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return resources.SnapshotURI{}, "", status.Errorf(codes.InvalidArgument, "local path %q is outside %q", dir, p.root)
	}
	if len(files) == 0 {
		return resources.SnapshotURI{}, "", status.Error(codes.InvalidArgument, "no files requested")
	}
	if err := resources.ValidateSnapshotFileNames(files); err != nil {
		return resources.SnapshotURI{}, "", status.Error(codes.InvalidArgument, err.Error())
	}
	return uri, rel, nil
}

// openDir opens rel, a directory below p.root, through an os.Root at p.root,
// so a symlink anywhere on the path cannot lead outside p.root.
func (p *NodePlugin) openDir(rel string) (*os.Root, error) {
	base, err := os.OpenRoot(p.root)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	return base.OpenRoot(rel)
}
