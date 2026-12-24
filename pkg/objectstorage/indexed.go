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

package objectstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"time"

	"go.ate.dev/substrate/pkg/lazysnapshot"
)

// frameHookError latches the first error a parZstd frame observer hits, so a
// callback with no return value of its own (see parZstd.observer) can still
// fail the upload instead of silently building a wrong index.
type frameHookError struct {
	mu  sync.Mutex
	err error
}

func (h *frameHookError) set(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err == nil {
		h.err = err
	}
}

func (h *frameHookError) get() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

// ValidateLazyFrameSize checks a configured lazy-restore frame size: 0 selects
// the 1 MiB default, otherwise it must be a power of two in [256 KiB, 8 MiB].
func ValidateLazyFrameSize(frameSize int64) error {
	if frameSize == 0 {
		return nil
	}
	if frameSize < lazyMinFrameSize || frameSize > parZstdChunk {
		return fmt.Errorf("lazy frame size %d must be between %d and %d bytes", frameSize, lazyMinFrameSize, parZstdChunk)
	}
	if frameSize&(frameSize-1) != 0 {
		return fmt.Errorf("lazy frame size %d must be a power of two", frameSize)
	}
	return nil
}

// clampFrameSize applies SendFileIndexed's frameSize default and bounds: 1
// MiB when unset, clamped to [lazyMinFrameSize, parZstdChunk].
func clampFrameSize(frameSize int64) int64 {
	switch {
	case frameSize <= 0:
		return parZstdMinChunk
	case frameSize < lazyMinFrameSize:
		return lazyMinFrameSize
	case frameSize > parZstdChunk:
		return parZstdChunk
	default:
		return frameSize
	}
}

// writeSparseExtentsIndexed is writeSparseExtents plus a lazysnapshot index:
// every frame and extent writeSparseBody reports is recorded into b in write
// order, so b describes exactly the bytes written to dst.
func writeSparseExtentsIndexed(ctx context.Context, dst io.Writer, src *os.File, size int64, exts []extentRange, workers int, chunk int64, b *lazysnapshot.IndexBuilder) (logical, dataBytes int64, err error) {
	if err := writeSparseHeader(dst); err != nil {
		return 0, 0, err
	}
	hookErr := &frameHookError{}
	zw := newParZstdChunkObserved(dst, workers, chunk, func(streamLen int, comp []byte) {
		sum := sha256.Sum256(comp)
		if err := b.AddFrame(len(comp), streamLen, sum); err != nil {
			hookErr.set(err)
		}
	})
	idxExts := make([]lazysnapshot.Extent, 0, len(exts))
	logical, dataBytes, err = writeSparseBody(ctx, zw, src, size, exts, func(off, length, streamOff int64) {
		idxExts = append(idxExts, lazysnapshot.Extent{FileOff: off, Length: length, StreamOff: streamOff})
	})
	if err != nil {
		return 0, 0, err
	}
	if err := hookErr.get(); err != nil {
		return 0, 0, err
	}
	if err := b.SetExtents(size, idxExts); err != nil {
		return 0, 0, err
	}
	return logical, dataBytes, nil
}

// writeSparseZstdIndexed is writeSparseZstd plus a lazysnapshot index; see
// writeSparseExtentsIndexed.
func writeSparseZstdIndexed(ctx context.Context, dst io.Writer, src *os.File, workers int, chunk int64, b *lazysnapshot.IndexBuilder) (logical, dataBytes int64, err error) {
	fi, err := src.Stat()
	if err != nil {
		return 0, 0, err
	}
	size := fi.Size()
	exts, _, err := sparseExtents(src, size)
	if err != nil {
		return 0, 0, err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return 0, 0, err
	}
	return writeSparseExtentsIndexed(ctx, dst, src, size, exts, workers, chunk, b)
}

// writePlainIndexed writes src to w as a lazysnapshot LayoutPlain object: a
// zstd stream cut into independently decodable, indexed frames (unlike
// plainZstd's single streaming frame, which a random-access reader could not
// seek into). Used by writeContentIndexed when content is neither a
// *sparseFile nor an *os.File.
func writePlainIndexed(ctx context.Context, w io.Writer, src io.Reader, workers int, chunk int64, b *lazysnapshot.IndexBuilder) (int64, error) {
	hookErr := &frameHookError{}
	zw := newParZstdChunkObserved(w, workers, chunk, func(streamLen int, comp []byte) {
		sum := sha256.Sum256(comp)
		if err := b.AddFrame(len(comp), streamLen, sum); err != nil {
			hookErr.set(err)
		}
	})
	n, err := io.Copy(contextWriter{ctx: ctx, dst: zw}, src)
	if err != nil {
		zw.Close()
		return n, err
	}
	if err := zw.Close(); err != nil {
		return n, err
	}
	if err := hookErr.get(); err != nil {
		return n, err
	}
	if err := b.SetPlain(n); err != nil {
		return n, err
	}
	return n, nil
}

// writeContentIndexed is writeContent plus a lazysnapshot index, built into b
// as content is compressed to out.
func writeContentIndexed(ctx context.Context, out io.Writer, content io.Reader, workers int, chunk int64, b *lazysnapshot.IndexBuilder) (writeContentResult, error) {
	if sf, ok := content.(*sparseFile); ok {
		logical, populated, err := writeSparseExtentsIndexed(ctx, out, sf.File, sf.size, sf.exts, workers, chunk, b)
		if err != nil {
			return writeContentResult{}, err
		}
		return writeContentResult{logicalBytes: logical, populatedBytes: populated, sparse: true}, nil
	}
	if f, ok := content.(*os.File); ok {
		logical, populated, err := writeSparseZstdIndexed(ctx, out, f, workers, chunk, b)
		if err != nil {
			return writeContentResult{}, err
		}
		return writeContentResult{logicalBytes: logical, populatedBytes: populated, sparse: true}, nil
	}
	logical, err := writePlainIndexed(ctx, out, content, workers, chunk, b)
	if err != nil {
		return writeContentResult{}, err
	}
	return writeContentResult{logicalBytes: logical, populatedBytes: logical}, nil
}

// SendFileIndexed uploads file exactly like SendFile — same sparse-extent
// format, same backend selection — but cuts frames at frameSize bytes
// (0 defaults to 1 MiB, clamped to [parZstdMinChunk, parZstdChunk]) and
// returns the marshalled pkg/lazysnapshot index describing the object as it
// was finally stored.
//
// Unlike SendFile, this never uses a backend's ranged parallel-part upload
// (e.g. gcsClient.PutSparseFile): that path fans the compressor out across
// goroutines by file range, and if it fell back to the single-stream path
// partway through, an index built from its abandoned parts would describe
// bytes that were never written. Compressing in one (optionally streamed)
// pass, as writeContentIndexed does, keeps the index and the stored object
// always in lock-step, including across a PutObject-level retry: retries
// resend bytes writeContentIndexed already produced, never recompress.
func (u *Uploader) SendFileIndexed(ctx context.Context, url string, file *os.File, frameSize int64) (index []byte, err error) {
	ctx, span := tracer.Start(ctx, "sendFileIndexedToGCSWithZstd")
	defer span.End()

	chunk := clampFrameSize(frameSize)
	bucket, object, err := ParseObjectURL(url)
	if err != nil {
		return nil, fmt.Errorf("while parsing URL: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	position, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	exts, populated, err := sparseExtents(file, info.Size())
	if err != nil {
		return nil, err
	}
	if _, err := file.Seek(position, io.SeekStart); err != nil {
		return nil, err
	}
	sf := &sparseFile{File: file, size: info.Size(), exts: exts, populated: populated}

	buffers := uploadBufferMemory(u.client)
	memChunk := max(chunk, parZstdMinChunk)
	workers := min(int64(runtime.GOMAXPROCS(0)), max((u.budget.capacity-buffers)/parZstdWorkerMemory(memChunk), 1))
	workers = max(min(workers, populated/chunk+1), 1)
	streamMax := sparseEncodedBound(populated, len(exts))
	memory := streamBufferMemory(u.client, streamMax) + workers*parZstdWorkerMemory(memChunk)
	if err := u.budget.reserved.Acquire(ctx, memory); err != nil {
		return nil, fmt.Errorf("waiting for upload memory: %w", err)
	}
	defer u.budget.reserved.Release(memory)

	b := &lazysnapshot.IndexBuilder{}
	tStart := time.Now()
	var res writeContentResult
	if _, ok := u.client.(streamingPutter); ok {
		res, err = sendStreamingIndexedZstd(ctx, u.client, bucket, object, sf, int(workers), chunk, streamMax, b)
	} else {
		res, err = sendBufferedIndexedZstd(ctx, u.client, bucket, object, sf, int(workers), chunk, b)
	}
	if err != nil {
		return nil, err
	}
	indexBytes, _, err := b.Marshal()
	if err != nil {
		return nil, fmt.Errorf("while marshalling index for %q: %w", object, err)
	}
	slog.InfoContext(ctx, "Compressed indexed zstd upload",
		slog.String("object", object), slog.Bool("sparse", res.sparse),
		slog.Int64("logical_bytes", res.logicalBytes), slog.Int64("populated_bytes", res.populatedBytes),
		slog.Int64("frame_size", chunk), slog.Duration("total", time.Since(tStart)))
	return indexBytes, nil
}

// sendBufferedIndexedZstd is sendBufferedZstd plus a lazysnapshot index.
func sendBufferedIndexedZstd(ctx context.Context, client ObjectStorage, bucket, object string, content io.Reader, workers int, chunk int64, b *lazysnapshot.IndexBuilder) (writeContentResult, error) {
	tmpFile, err := os.CreateTemp("", "substrate-upload-compress-")
	if err != nil {
		return writeContentResult{}, fmt.Errorf("while creating temp compress file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	res, err := writeContentIndexed(ctx, tmpFile, content, workers, chunk, b)
	if err != nil {
		return writeContentResult{}, fmt.Errorf("while compressing %q: %w", object, err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return writeContentResult{}, fmt.Errorf("while seeking temp file: %w", err)
	}
	if err := client.PutObject(ctx, bucket, object, tmpFile); err != nil {
		return writeContentResult{}, fmt.Errorf("while putting object %q: %w", object, err)
	}
	return res, nil
}

// sendStreamingIndexedZstd is sendStreamingZstd plus a lazysnapshot index.
func sendStreamingIndexedZstd(ctx context.Context, client ObjectStorage, bucket, object string, content io.Reader, workers int, chunk, streamMax int64, b *lazysnapshot.IndexBuilder) (writeContentResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		res writeContentResult
		err error
	}
	pr, pw := io.Pipe()
	ch := make(chan result, 1)
	go func() {
		res, err := writeContentIndexed(ctx, pw, content, workers, chunk, b)
		_ = pw.CloseWithError(err)
		ch <- result{res: res, err: err}
	}()

	var body io.Reader = pr
	if streamMax >= 0 {
		body = boundedReader{Reader: pr, max: streamMax}
	}
	putErr := client.PutObject(ctx, bucket, object, body)
	if putErr != nil {
		cancel()
		_ = pr.CloseWithError(putErr)
	}
	r := <-ch
	if putErr != nil {
		return writeContentResult{}, fmt.Errorf("while putting object %q: %w", object, putErr)
	}
	if r.err != nil {
		return writeContentResult{}, fmt.Errorf("while compressing %q: %w", object, r.err)
	}
	return r.res, nil
}
