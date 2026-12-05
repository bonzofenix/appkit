// Package blob stores files in an S3-compatible bucket (Cloudflare R2,
// Railway buckets), in memory for tests, or on local disk for development.
//
// It started from 3d-models' internal/blob (the interface, Mem, sha256
// metadata) and adds phototracker's presigned PUT with post-upload
// verification, booktracker's presigned downloads under a file name with a
// local-disk fallback, and tangotracker's multipart uploads, batch deletes
// and Range reads.
//
// Keys are the app's: this package never renames anything, so objects an app
// already wrote stay where they are. ContentKey builds the content-addressed
// shapes the apps use.
package blob

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

var (
	// ErrNotFound is returned when a key holds no object.
	ErrNotFound = errors.New("blob: not found")
	// ErrNotPresignable is returned by a backend that has no URL to give
	// (Local): the caller streams the bytes itself instead.
	ErrNotPresignable = errors.New("blob: this store cannot presign URLs")
	// ErrInvalidRange is returned for a Range that starts past the end.
	ErrInvalidRange = errors.New("blob: range not satisfiable")
)

// Info describes one stored object.
type Info struct {
	Key  string
	Size int64
	// SHA256 is the hex sha256 recorded as the object's metadata when it
	// was written, "" if none was (or in a listing, which carries no
	// metadata).
	SHA256      string
	ContentType string // "" in a listing
	Modified    time.Time
}

// Object is a streamed read of one object, with the headers a player needs.
type Object struct {
	Body          io.ReadCloser
	ContentType   string
	ContentLength int64
	// ContentRange is set only when a range was served, and is what tells a
	// browser it may seek.
	ContentRange string
	// Status is 206 for a range, 200 for the whole object.
	Status int
}

// PresignedPut is an upload a client makes without credentials of its own.
type PresignedPut struct {
	URL    string
	Method string // PUT
	// Header must be sent exactly: Content-Type and, when a sha256 was
	// given, x-amz-meta-sha256 are signed into the URL, so the bucket
	// refuses an upload without them.
	Header http.Header
}

// Store is everything the apps need from the bucket.
type Store interface {
	// Head returns the object's info, ok=false when absent. Errors are
	// real failures only, never "not there".
	Head(ctx context.Context, key string) (info Info, ok bool, err error)
	// Put writes an object, replacing any at key. size is the body's length,
	// or -1 when unknown. sha256hex, when not empty, is stored as metadata
	// for later verification. Large bodies go up in parts.
	Put(ctx context.Context, key string, body io.Reader, size int64, contentType, sha256hex string) error
	// Get streams an object; ErrNotFound when absent. The caller closes it.
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	// GetRange streams an object honouring an HTTP Range header
	// ("bytes=0-99", "bytes=100-", "bytes=-500"); "" reads it all. A
	// header that is malformed or names several ranges is ignored, as S3
	// does. ErrInvalidRange when the range starts past the end.
	GetRange(ctx context.Context, key, rangeHeader string) (*Object, error)
	// Delete removes one object. Deleting a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// DeleteMany removes objects in batches and returns the keys the bucket
	// refused. A refusal is not an error: count only what was not refused.
	DeleteMany(ctx context.Context, keys []string) (refused []string, err error)
	// Copy duplicates an object inside the bucket, metadata included.
	// ErrNotFound when src is absent.
	Copy(ctx context.Context, src, dst string) error
	// List returns every object under prefix, in key order.
	List(ctx context.Context, prefix string) ([]Info, error)
	// PresignGet returns a temporary URL to read one object.
	// ErrNotPresignable from a store without URLs.
	PresignGet(ctx context.Context, key string, ttl time.Duration, opts ...GetOption) (string, error)
	// PresignPut returns a temporary upload a client makes directly. The
	// content type, and the sha256 when given, are signed into it.
	PresignPut(ctx context.Context, key, contentType string, ttl time.Duration, sha256hex string) (*PresignedPut, error)
}

// GetOption adjusts a presigned GET.
type GetOption func(*getOptions)

type getOptions struct {
	downloadName string
}

// WithDownloadName makes the browser save the object as name
// (Content-Disposition: attachment), as booktracker's downloads do.
func WithDownloadName(name string) GetOption {
	return func(o *getOptions) { o.downloadName = name }
}

func applyGet(opts []GetOption) getOptions {
	var o getOptions
	for _, f := range opts {
		f(&o)
	}
	return o
}

// MetaSHA256 is the user-metadata key the sha256 is stored under
// (x-amz-meta-sha256), as 3d-models writes it.
const MetaSHA256 = "sha256"
