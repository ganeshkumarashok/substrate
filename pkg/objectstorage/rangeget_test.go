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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"google.golang.org/api/option"
)

// s3RangeTestClient starts a test HTTP server driven by handler and wraps it
// in a real S3 client (see s3ErrorClient in s3_test.go for the fixed-response
// version of the same approach): GetObjectRange goes through the real SDK's
// request signing and response parsing, not a fake.
func s3RangeTestClient(t *testing.T, handler http.HandlerFunc) ObjectStorage {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return NewS3Client(s3.New(s3.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("ak", "sk", ""),
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		// Disable retry backoff to keep tests fast.
		RetryMaxAttempts: 1,
	}))
}

// gcsRangeTestClient wraps rt in a real GCS client with no connection pool:
// these tests make one request at a time, and gcsClient.nextClient falls back
// to the wrapped client when the pool is empty (see gcscompose.go).
func gcsRangeTestClient(t *testing.T, rt http.RoundTripper) ObjectStorage {
	t.Helper()
	client, err := storage.NewClient(t.Context(), option.WithHTTPClient(&http.Client{Transport: rt}), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &gcsClient{client: client}
}

// TestS3GetObjectRangeExactLength checks the happy path: the right Range
// header goes out, and exactly n bytes come back.
func TestS3GetObjectRangeExactLength(t *testing.T) {
	data := []byte("0123456789abcdefghij")
	off, n := int64(4), int64(6) // "456789"
	gotRange := make(chan string, 1)
	store := s3RangeTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotRange <- r.Header.Get("Range")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, off+n-1, len(data)))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", n))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[off : off+n])
	})

	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", off, n)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	if want := byteRange(off, n); <-gotRange != want {
		t.Errorf("Range header, want %q", want)
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("reading range: %v", err)
	}
	if want := data[off : off+n]; !bytes.Equal(got, want) {
		t.Fatalf("GetObjectRange = %q, want %q", got, want)
	}
}

// TestGCSGetObjectRangeExactLength is TestS3GetObjectRangeExactLength for GCS.
func TestGCSGetObjectRangeExactLength(t *testing.T) {
	data := []byte("0123456789abcdefghij")
	off, n := int64(4), int64(6) // "456789"
	gotRange := make(chan string, 1)
	store := gcsRangeTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotRange <- r.Header.Get("Range")
		return &http.Response{
			StatusCode:    http.StatusPartialContent,
			Header:        http.Header{"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", off, off+n-1, len(data))}},
			ContentLength: n,
			Body:          io.NopCloser(bytes.NewReader(data[off : off+n])),
		}, nil
	}))

	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", off, n)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	if want := byteRange(off, n); <-gotRange != want {
		t.Errorf("Range header, want %q", want)
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("reading range: %v", err)
	}
	if want := data[off : off+n]; !bytes.Equal(got, want) {
		t.Fatalf("GetObjectRange = %q, want %q", got, want)
	}
}

// TestS3GetObjectRangeReportsSize checks that GetObjectRange's result
// implements SizeReporter from the server's Content-Range header, at no
// extra request: the lazy-restore plugin's session byte budget
// (internal/objectstoreplugin's OpenReadSession) relies on this to learn an
// object's total size from the same 1-byte probe it already issues for
// authorization.
func TestS3GetObjectRangeReportsSize(t *testing.T) {
	const total = 123456
	store := s3RangeTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-0/%d", total))
		w.Header().Set("Content-Length", "1")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte{'x'})
	})
	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, 1)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	sr, ok := rc.(SizeReporter)
	if !ok {
		t.Fatalf("GetObjectRange's result does not implement SizeReporter")
	}
	if size, known := sr.ObjectSize(); !known || size != total {
		t.Errorf("ObjectSize() = (%d, %v), want (%d, true)", size, known, total)
	}
}

// TestS3GetObjectRangeUnknownSizeContentRange checks that an unsatisfiable-
// range Content-Range ("bytes a-b/*", which S3 sends when it does not know
// the total) reports no size, rather than a bogus one.
func TestS3GetObjectRangeUnknownSizeContentRange(t *testing.T) {
	store := s3RangeTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-0/*")
		w.Header().Set("Content-Length", "1")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte{'x'})
	})
	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, 1)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	sr, ok := rc.(SizeReporter)
	if !ok {
		t.Fatalf("GetObjectRange's result does not implement SizeReporter")
	}
	if _, known := sr.ObjectSize(); known {
		t.Errorf("ObjectSize() reported known for an unsatisfiable Content-Range")
	}
}

// TestGCSGetObjectRangeReportsSize is TestS3GetObjectRangeReportsSize for
// GCS: the client library parses the size into the Reader's Attrs for us.
func TestGCSGetObjectRangeReportsSize(t *testing.T) {
	const total = 654321
	store := gcsRangeTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusPartialContent,
			Header:        http.Header{"Content-Range": {fmt.Sprintf("bytes 0-0/%d", total)}},
			ContentLength: 1,
			Body:          io.NopCloser(bytes.NewReader([]byte{'x'})),
		}, nil
	}))
	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, 1)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	sr, ok := rc.(SizeReporter)
	if !ok {
		t.Fatalf("GetObjectRange's result does not implement SizeReporter")
	}
	if size, known := sr.ObjectSize(); !known || size != total {
		t.Errorf("ObjectSize() = (%d, %v), want (%d, true)", size, known, total)
	}
}

// TestParseContentRangeTotal is a table test of parseContentRangeTotal's
// parsing and rejection cases directly, since the S3/GCS tests above only
// cover the two shapes a real backend sends.
func TestParseContentRangeTotal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		want   int64
		wantOK bool
	}{
		{"well formed", "bytes 0-99/1000", 1000, true},
		{"unknown total", "bytes 0-99/*", 0, false},
		{"empty header", "", 0, false},
		{"missing unit", "0-99/1000", 0, false},
		{"missing slash", "bytes 0-99", 0, false},
		{"non-numeric total", "bytes 0-99/abc", 0, false},
		{"negative total", "bytes 0-99/-5", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseContentRangeTotal(tc.header)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("parseContentRangeTotal(%q) = (%d, %v), want (%d, %v)", tc.header, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestS3GetObjectRangeAbsentObject checks that a ranged GET for a missing
// object maps to ErrObjectNotFound, exactly like a whole-object GetObject
// (see TestS3GetObjectClassifiesAbsence in s3_test.go).
func TestS3GetObjectRangeAbsentObject(t *testing.T) {
	store := s3RangeTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>nope</Message></Error>`))
	})
	_, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, 10)
	if !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("GetObjectRange on a missing object: err = %v, want ErrObjectNotFound", err)
	}
}

// TestGCSGetObjectRangeAbsentObject is TestS3GetObjectRangeAbsentObject for
// GCS: a bare 404 is ErrObjectNotExist regardless of body (readerReopen checks
// the status code alone), which GetObjectRange must map to ErrObjectNotFound.
func TestGCSGetObjectRangeAbsentObject(t *testing.T) {
	store := gcsRangeTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	_, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, 10)
	if !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("GetObjectRange on a missing object: err = %v, want ErrObjectNotFound", err)
	}
}

// TestS3GetObjectRangeShortBody checks that a backend serving fewer bytes
// than it declared (a genuinely short body, not merely an absent object) ends
// in io.ErrUnexpectedEOF, not a silent truncation the caller could mistake
// for a clean, if small, read.
func TestS3GetObjectRangeShortBody(t *testing.T) {
	const n = 10
	store := s3RangeTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/100", n-1))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", n))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, n-4)) // declares n, serves n-4.
	})
	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, n)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	_, err = io.ReadAll(rc)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reading a short range: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

// TestGCSGetObjectRangeShortBody is TestS3GetObjectRangeShortBody for GCS.
func TestGCSGetObjectRangeShortBody(t *testing.T) {
	const n = 10
	store := gcsRangeTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusPartialContent,
			Header:        http.Header{"Content-Range": {fmt.Sprintf("bytes 0-%d/100", n-1)}},
			ContentLength: n,
			Body:          io.NopCloser(bytes.NewReader(bytes.Repeat([]byte{'x'}, n-4))), // declares n, serves n-4.
		}, nil
	}))
	rc, err := store.(RangeGetter).GetObjectRange(context.Background(), "bkt", "obj", 0, n)
	if err != nil {
		t.Fatalf("GetObjectRange: %v", err)
	}
	defer rc.Close()
	_, err = io.ReadAll(rc)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reading a short range: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

// TestParseObjectURL covers gs://, s3:// and malformed inputs: unit C (the
// plugin read server) uses this to recover the bucket/object pair a session's
// capability was scoped to.
func TestParseObjectURL(t *testing.T) {
	for _, tc := range []struct {
		name       string
		url        string
		wantBucket string
		wantObject string
		wantErr    bool
	}{
		{name: "gs", url: "gs://my-bucket/path/to/object.zstd", wantBucket: "my-bucket", wantObject: "path/to/object.zstd"},
		{name: "s3", url: "s3://my-bucket/path/to/object.zstd", wantBucket: "my-bucket", wantObject: "path/to/object.zstd"},
		{name: "no object", url: "gs://my-bucket", wantBucket: "my-bucket", wantObject: ""},
		{name: "malformed", url: "://not a url", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bucket, object, err := ParseObjectURL(tc.url)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseObjectURL(%q) = (%q, %q, nil), want an error", tc.url, bucket, object)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseObjectURL(%q): %v", tc.url, err)
			}
			if bucket != tc.wantBucket || object != tc.wantObject {
				t.Fatalf("ParseObjectURL(%q) = (%q, %q), want (%q, %q)", tc.url, bucket, object, tc.wantBucket, tc.wantObject)
			}
		})
	}
}
