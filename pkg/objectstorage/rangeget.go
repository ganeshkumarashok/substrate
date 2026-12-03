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
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"cloud.google.com/go/storage"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// RangeGetter is implemented by a backend that can fetch one byte range of an
// object directly, serving raw bytes without decoding them. The lazy-restore
// read server (cmd/objectstore-plugin) uses it to answer a ranged GET for a
// lazysnapshot frame: the plugin itself never decodes a snapshot, only the
// gofer that already holds the capability to read it does (see the design
// doc's least-privilege requirement).
type RangeGetter interface {
	// GetObjectRange returns exactly n bytes of object starting at off, or an
	// error — including when the object has fewer than off+n bytes, which is
	// a short read, not a partial result.
	GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error)
}

var (
	_ RangeGetter = (*s3Client)(nil)
	_ RangeGetter = (*gcsClient)(nil)
)

// SizeReporter is implemented by the io.ReadCloser a RangeGetter's
// GetObjectRange returns when the backend's own range response also carried
// the object's total size — not an extra round trip, since both backends put
// it on the same response the caller already made for its own bytes: S3 in
// the Content-Range header ("bytes a-b/<total>"), GCS on the Reader it
// returns (Attrs.Size). A caller that does not care about the size can
// ignore this entirely; every RangeGetter result is still a plain
// io.ReadCloser first (lazy restore's session byte budget, readsession.go
// OpenReadSession, is the one caller that uses it today).
type SizeReporter interface {
	// ObjectSize returns the object's total size and true, or (0, false) if
	// this particular response did not report one (an unparsable or "*"
	// Content-Range, or a backend/mock that does not set it).
	ObjectSize() (int64, bool)
}

// ParseObjectURL splits an object store URL, such as "gs://bucket/path/to/object",
// into its bucket and object name.
func ParseObjectURL(url string) (bucket, object string, err error) {
	return parseGCSURL(url)
}

// GetObjectRange implements RangeGetter for S3, reusing the ranged-GET
// request GetObject already issues per chunk (see s3ranged.go). The returned
// reader also implements SizeReporter from out.ContentRange ("bytes
// a-b/<total>"), when S3 set one: parseContentRangeTotal.
func (s *s3Client) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(object),
		Range:  aws.String(byteRange(off, n)),
	})
	if err != nil {
		if objectAbsent(err) {
			return nil, fmt.Errorf("%w: Failed to get S3 Bucket:%q, Object:%q", ErrObjectNotFound, bucket, object)
		}
		return nil, fmt.Errorf("while opening range %d+%d of %q: %w", off, n, object, err)
	}
	total := int64(-1)
	if t, ok := parseContentRangeTotal(aws.ToString(out.ContentRange)); ok {
		total = t
	}
	return newExactReader(out.Body, n, total), nil
}

// GetObjectRange implements RangeGetter for GCS, reusing the ranged-read
// request GetObject already issues per chunk (see gcsranged.go). It goes out
// on a pooled client, like every other single-request transfer (see
// gcsClient.nextClient). The returned reader also implements SizeReporter
// from rc.Attrs.Size, which the GCS client library already parses out of the
// response for us.
func (g *gcsClient) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	rc, err := g.nextClient().Bucket(bucket).Object(object).NewRangeReader(ctx, off, n)
	if err != nil {
		if errors.Is(err, storage.ErrObjectNotExist) || errors.Is(err, storage.ErrBucketNotExist) {
			return nil, fmt.Errorf("%w: Bucket:%q, Object:%q", ErrObjectNotFound, bucket, object)
		}
		return nil, fmt.Errorf("while opening range %d+%d of %q: %w", off, n, object, err)
	}
	total := int64(-1)
	if rc.Attrs.Size > 0 {
		total = rc.Attrs.Size
	}
	return newExactReader(rc, n, total), nil
}

// parseContentRangeTotal extracts the total size from an HTTP Content-Range
// response header of the form "bytes a-b/total" (RFC 9110 §14.4). It reports
// (0, false) for an unparsable header, an empty one, or the unsatisfied-range
// form "bytes a-b/*" S3 may send when it does not know the total — none of
// those are errors for the caller, just "no size known from this response".
func parseContentRangeTotal(header string) (int64, bool) {
	const prefix = "bytes "
	if !strings.HasPrefix(header, prefix) {
		return 0, false
	}
	_, totalPart, ok := strings.Cut(strings.TrimPrefix(header, prefix), "/")
	if !ok || totalPart == "" || totalPart == "*" {
		return 0, false
	}
	total, err := strconv.ParseInt(totalPart, 10, 64)
	if err != nil || total < 0 {
		return 0, false
	}
	return total, true
}

// exactReader wraps a ranged read's body so Read never silently hands back
// fewer than want bytes: a short body (the backend had less than off+n) ends
// in io.ErrUnexpectedEOF instead of a quiet io.EOF, matching RangeGetter's
// exactly-n-bytes-or-an-error contract. It also implements SizeReporter when
// its caller knew the object's total size (totalSize >= 0); -1 means
// unknown.
type exactReader struct {
	r         io.Reader
	body      io.Closer
	want      int64
	read      int64
	totalSize int64
}

func newExactReader(body io.ReadCloser, n, totalSize int64) io.ReadCloser {
	return &exactReader{r: io.LimitReader(body, n), body: body, want: n, totalSize: totalSize}
}

func (e *exactReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.read += int64(n)
	if err == io.EOF && e.read < e.want {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (e *exactReader) Close() error { return e.body.Close() }

// ObjectSize implements SizeReporter.
func (e *exactReader) ObjectSize() (int64, bool) {
	if e.totalSize < 0 {
		return 0, false
	}
	return e.totalSize, true
}

var _ SizeReporter = (*exactReader)(nil)
