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

// ParseObjectURL splits an object store URL, such as "gs://bucket/path/to/object",
// into its bucket and object name.
func ParseObjectURL(url string) (bucket, object string, err error) {
	return parseGCSURL(url)
}

// GetObjectRange implements RangeGetter for S3, reusing the ranged-GET
// request GetObject already issues per chunk (see s3ranged.go).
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
	return newExactReader(out.Body, n), nil
}

// GetObjectRange implements RangeGetter for GCS, reusing the ranged-read
// request GetObject already issues per chunk (see gcsranged.go). It goes out
// on a pooled client, like every other single-request transfer (see
// gcsClient.nextClient).
func (g *gcsClient) GetObjectRange(ctx context.Context, bucket, object string, off, n int64) (io.ReadCloser, error) {
	rc, err := g.nextClient().Bucket(bucket).Object(object).NewRangeReader(ctx, off, n)
	if err != nil {
		if errors.Is(err, storage.ErrObjectNotExist) || errors.Is(err, storage.ErrBucketNotExist) {
			return nil, fmt.Errorf("%w: Bucket:%q, Object:%q", ErrObjectNotFound, bucket, object)
		}
		return nil, fmt.Errorf("while opening range %d+%d of %q: %w", off, n, object, err)
	}
	return newExactReader(rc, n), nil
}

// exactReader wraps a ranged read's body so Read never silently hands back
// fewer than want bytes: a short body (the backend had less than off+n) ends
// in io.ErrUnexpectedEOF instead of a quiet io.EOF, matching RangeGetter's
// exactly-n-bytes-or-an-error contract.
type exactReader struct {
	r    io.Reader
	body io.Closer
	want int64
	read int64
}

func newExactReader(body io.ReadCloser, n int64) io.ReadCloser {
	return &exactReader{r: io.LimitReader(body, n), body: body, want: n}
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
