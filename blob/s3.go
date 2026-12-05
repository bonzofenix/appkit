package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// DefaultPartSize is the multipart part size: tangotracker's and
// booktracker's 16 MiB. Bodies up to this size go up in one PUT.
const DefaultPartSize = 16 << 20

// minPartSize is S3's smallest part (except the last).
const minPartSize = 5 << 20

// maxParts is S3's part limit.
const maxParts = 10000

// deleteBatch is the most keys one DeleteObjects call accepts.
const deleteBatch = 1000

// S3 is a Store over one S3-compatible bucket.
type S3 struct {
	client       *s3.Client
	presign      *s3.PresignClient
	bucket       string
	partSize     int64
	concurrency  int
	prefix       string
	checksumMode bool
	cacheControl string
}

// Option adjusts Open.
type Option func(*s3Options)

type s3Options struct {
	partSize     int64
	concurrency  int
	pathStyle    bool
	httpClient   *http.Client
	prefix       string
	checksumMode bool
	cacheControl string
}

// WithPartSize sets the multipart part size (at least 5 MiB).
func WithPartSize(n int64) Option { return func(o *s3Options) { o.partSize = n } }

// WithConcurrency sets how many parts upload at once. The default is 1, for
// the memory-tight VPS (booktracker); tangotracker uploads 3 from the Mac.
// Each part in flight holds up to one part size in memory unless the body
// is an io.ReaderAt (a file).
func WithConcurrency(n int) Option { return func(o *s3Options) { o.concurrency = n } }

// WithPathStyle addresses the bucket in the path rather than the host name.
func WithPathStyle() Option { return func(o *s3Options) { o.pathStyle = true } }

// WithHTTPClient sets the HTTP client the SDK uses.
func WithHTTPClient(c *http.Client) Option { return func(o *s3Options) { o.httpClient = c } }

// WithKeyPrefix files every key under a fixed prefix in the bucket ("audio/"
// for gigs): the app keeps using its own names, and every method adds the
// prefix on the way in and strips it on the way out (List, DeleteMany's
// refusals). List only sees objects under the prefix.
func WithKeyPrefix(p string) Option { return func(o *s3Options) { o.prefix = p } }

// WithChecksumMode makes Head ask for the object's checksum (x-amz-checksum-mode:
// ENABLED) and report the sha256 the bucket verified on upload as
// Info.ChecksumSHA256, which Verify accepts. Pair it with SignChecksum.
func WithChecksumMode() Option { return func(o *s3Options) { o.checksumMode = true } }

// WithCacheControl stores a Cache-Control header with every object Put
// writes (gigs' server-side writes). Presigned uploads sign their own with
// SignCacheControl.
func WithCacheControl(v string) Option { return func(o *s3Options) { o.cacheControl = v } }

// Open builds a client for the configured bucket.
//
// R2's region is "auto", which the SDK will not sign with, so a fixed value
// stands in -- harmless because the endpoint is explicit and R2 ignores the
// region.
func Open(cfg Config, opts ...Option) (*S3, error) {
	if !cfg.Configured() {
		return nil, errors.New("blob: bucket not configured")
	}
	o := s3Options{partSize: DefaultPartSize, concurrency: 1}
	for _, f := range opts {
		f(&o)
	}
	if o.partSize < minPartSize {
		return nil, fmt.Errorf("blob: part size %d is below S3's 5 MiB minimum", o.partSize)
	}
	if o.concurrency < 1 {
		o.concurrency = 1
	}
	region := cfg.Region
	if region == "" || region == "auto" {
		region = "us-east-1"
	}
	awsCfg := aws.Config{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, ""),
	}
	if o.httpClient != nil {
		awsCfg.HTTPClient = o.httpClient
	}
	client := s3.NewFromConfig(awsCfg, func(so *s3.Options) {
		if cfg.Endpoint != "" {
			so.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		so.UsePathStyle = o.pathStyle
	})
	return &S3{client: client, presign: s3.NewPresignClient(client), bucket: cfg.Bucket,
		partSize: o.partSize, concurrency: o.concurrency, prefix: o.prefix,
		checksumMode: o.checksumMode, cacheControl: o.cacheControl}, nil
}

// k is the object's name in the bucket: the key under WithKeyPrefix.
func (s *S3) k(key string) string { return s.prefix + key }

// KeyPrefix is the WithKeyPrefix prefix, "" without one.
func (s *S3) KeyPrefix() string { return s.prefix }

// Client is the underlying SDK client, for what this package does not cover.
func (s *S3) Client() *s3.Client { return s.client }

// Bucket is the bucket's name.
func (s *S3) Bucket() string { return s.bucket }

// isNotFound matches on type and status, never on the error text: a
// substring check for "404" also matches a proxy's error page or a key with
// 404 in its name, turning an outage into "absent".
func isNotFound(err error) bool {
	var nf *types.NotFound
	var nsk *types.NoSuchKey
	if errors.As(err, &nf) || errors.As(err, &nsk) {
		return true
	}
	return httpStatus(err) == http.StatusNotFound
}

func httpStatus(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func (s *S3) Head(ctx context.Context, key string) (Info, bool, error) {
	in := &s3.HeadObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key))}
	if s.checksumMode {
		in.ChecksumMode = types.ChecksumModeEnabled
	}
	out, err := s.client.HeadObject(ctx, in)
	if err != nil {
		if isNotFound(err) {
			return Info{}, false, nil
		}
		return Info{}, false, fmt.Errorf("head %s: %w", key, err)
	}
	return Info{Key: key, Size: aws.ToInt64(out.ContentLength), SHA256: out.Metadata[MetaSHA256],
		ContentType: aws.ToString(out.ContentType), Modified: aws.ToTime(out.LastModified),
		ChecksumSHA256: checksumHex(aws.ToString(out.ChecksumSHA256))}, true, nil
}

func (s *S3) Put(ctx context.Context, key string, body io.Reader, size int64, contentType, sha string) error {
	name := key
	key = s.k(key)
	var first []byte
	if size < 0 {
		// Unknown length: read one part's worth to find out whether one
		// PUT will do.
		buf, err := io.ReadAll(io.LimitReader(body, s.partSize+1))
		if err != nil {
			return fmt.Errorf("put %s: read: %w", name, err)
		}
		if int64(len(buf)) <= s.partSize {
			return s.putObject(ctx, key, bytes.NewReader(buf), int64(len(buf)), contentType, sha)
		}
		first = buf
	} else if size <= s.partSize {
		rs, ok := body.(io.ReadSeeker)
		if !ok {
			// The SDK needs to rewind a body to retry or checksum it.
			buf := make([]byte, size)
			if _, err := io.ReadFull(body, buf); err != nil {
				return fmt.Errorf("put %s: read %d bytes: %w", name, size, err)
			}
			rs = bytes.NewReader(buf)
		}
		return s.putObject(ctx, key, rs, size, contentType, sha)
	}
	if err := s.putMultipart(ctx, key, body, size, first, contentType, sha); err != nil {
		return fmt.Errorf("put %s: %w", name, err)
	}
	return nil
}

func metadata(sha string) map[string]string {
	if sha == "" {
		return nil
	}
	return map[string]string{MetaSHA256: sha}
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return aws.String(s)
}

func (s *S3) putObject(ctx context.Context, key string, body io.ReadSeeker, size int64, contentType, sha string) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.bucket, Key: &key, Body: body, ContentLength: aws.Int64(size),
		ContentType: optString(contentType), Metadata: metadata(sha), CacheControl: optString(s.cacheControl),
	})
	if err != nil {
		return fmt.Errorf("put %s: %w", strings.TrimPrefix(key, s.prefix), err)
	}
	return nil
}

func (s *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key))})
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return nil, fmt.Errorf("get %s: %w", key, err)
	}
	return out.Body, nil
}

// GetRange passes the Range header to the bucket, so a proxied media
// element can still seek.
func (s *S3) GetRange(ctx context.Context, key, rangeHeader string) (*Object, error) {
	in := &s3.GetObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key))}
	if rangeHeader != "" {
		in.Range = aws.String(rangeHeader)
	}
	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		switch {
		case isNotFound(err):
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		case httpStatus(err) == http.StatusRequestedRangeNotSatisfiable:
			return nil, fmt.Errorf("%w: %s %s", ErrInvalidRange, key, rangeHeader)
		}
		return nil, fmt.Errorf("get %s [%s]: %w", key, rangeHeader, err)
	}
	o := &Object{
		Body:          out.Body,
		ContentType:   aws.ToString(out.ContentType),
		ContentLength: aws.ToInt64(out.ContentLength),
		ContentRange:  aws.ToString(out.ContentRange),
		Status:        http.StatusOK,
	}
	if o.ContentRange != "" {
		o.Status = http.StatusPartialContent
	}
	return o, nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key))}); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete %s: %w", key, err)
	}
	return nil
}

// DeleteMany is tangotracker's batch delete. DeleteObjects is a
// partial-success API: it answers 200 while reporting per-key failures in its
// body, so those are returned rather than dropped.
func (s *S3) DeleteMany(ctx context.Context, keys []string) (refused []string, err error) {
	for i := 0; i < len(keys); i += deleteBatch {
		batch := keys[i:min(i+deleteBatch, len(keys))]
		ids := make([]types.ObjectIdentifier, 0, len(batch))
		for _, k := range batch {
			ids = append(ids, types.ObjectIdentifier{Key: aws.String(s.k(k))})
		}
		out, err := s.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &s.bucket,
			Delete: &types.Delete{Objects: ids, Quiet: aws.Bool(true)},
		})
		if err != nil {
			return refused, fmt.Errorf("delete %d objects: %w", len(batch), err)
		}
		for _, e := range out.Errors {
			refused = append(refused, strings.TrimPrefix(aws.ToString(e.Key), s.prefix))
			log.Printf("blob: delete refused %s: %s %s", aws.ToString(e.Key), aws.ToString(e.Code), aws.ToString(e.Message))
		}
	}
	return refused, nil
}

// copySource builds x-amz-copy-source: "<bucket>/<key>" with every key
// segment URL-encoded, as the API requires (a raw "?" would be read as
// ?versionId; "%", "+" and non-ASCII would address another object or fail).
func copySource(bucket, key string) string {
	segs := strings.Split(key, "/")
	for i, sg := range segs {
		segs[i] = strings.ReplaceAll(url.QueryEscape(sg), "+", "%20")
	}
	return bucket + "/" + strings.Join(segs, "/")
}

// Copy is a server-side copy: the bytes never leave the provider.
func (s *S3) Copy(ctx context.Context, src, dst string) error {
	from := copySource(s.bucket, s.k(src))
	if _, err := s.client.CopyObject(ctx, &s3.CopyObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(dst)), CopySource: &from}); err != nil {
		if isNotFound(err) {
			return fmt.Errorf("%w: %s", ErrNotFound, src)
		}
		return fmt.Errorf("copy %s -> %s: %w", src, dst, err)
	}
	return nil
}

func (s *S3) List(ctx context.Context, prefix string) ([]Info, error) {
	var out []Info
	p := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: aws.String(s.k(prefix))})
	for p.HasMorePages() {
		pg, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", prefix, err)
		}
		for _, o := range pg.Contents {
			out = append(out, Info{Key: strings.TrimPrefix(aws.ToString(o.Key), s.prefix), Size: aws.ToInt64(o.Size),
				Modified: aws.ToTime(o.LastModified)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// PresignGet signs a GET. Downloads and playback go to the bucket directly
// instead of through the app: no egress billed twice, no large files through
// a small box.
func (s *S3) PresignGet(ctx context.Context, key string, ttl time.Duration, opts ...GetOption) (string, error) {
	o := applyGet(opts)
	in := &s3.GetObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key))}
	if o.downloadName != "" {
		in.ResponseContentDisposition = aws.String(DownloadDisposition(o.downloadName))
	}
	popts := []func(*s3.PresignOptions){s3.WithPresignExpires(ttl)}
	if o.window > 0 {
		if ttl <= o.window {
			return "", fmt.Errorf("presign get %s: ttl %s does not outlast the %s window", key, ttl, o.window)
		}
		popts = append(popts, func(po *s3.PresignOptions) {
			po.Presigner = windowSigner{inner: v4.NewSigner(func(so *v4.SignerOptions) { so.DisableURIPathEscaping = true }), window: o.window}
		})
	}
	req, err := s.presign.PresignGetObject(ctx, in, popts...)
	if err != nil {
		return "", fmt.Errorf("presign get %s: %w", key, err)
	}
	return req.URL, nil
}

// PresignPut signs a PUT a client makes directly (phototracker's uploads).
//
// The content type is signed in, so the client must send exactly that header
// or the bucket refuses: otherwise a presigned PUT is a blank cheque for any
// bytes at that key. The TTL wants to cover the largest file on a slow link
// and no more: an expired URL is a clear failure to retry, a long-lived one
// a credential sitting in a log.
//
// With SignChecksum the sha256 is signed as x-amz-checksum-sha256 instead of
// metadata, and the bucket refuses any other bytes; SignCacheControl signs
// the Cache-Control the object is stored with. (gigs' audio uploads.)
func (s *S3) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration, sha string, opts ...PutOption) (*PresignedPut, error) {
	o := applyPut(opts)
	in := &s3.PutObjectInput{Bucket: &s.bucket, Key: aws.String(s.k(key)), ContentType: optString(contentType),
		CacheControl: optString(o.cacheControl)}
	if o.checksum {
		sum, err := checksumOf(sha)
		if err != nil {
			return nil, err
		}
		in.ChecksumSHA256 = aws.String(sum)
	} else {
		in.Metadata = metadata(sha)
	}
	req, err := s.presign.PresignPutObject(ctx, in, s3.WithPresignExpires(ttl))
	if err != nil {
		return nil, fmt.Errorf("presign put %s: %w", key, err)
	}
	h := http.Header{}
	for k, vs := range req.SignedHeader {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	if contentType != "" && h.Get("Content-Type") == "" {
		h.Set("Content-Type", contentType)
	}
	return &PresignedPut{URL: req.URL, Method: req.Method, Header: h, Expires: time.Now().Add(ttl)}, nil
}

// windowSigner signs as of the start of the current window, so one object
// gets one URL per window (WithWindow; gigs' player).
type windowSigner struct {
	inner  *v4.Signer
	window time.Duration
}

func (w windowSigner) PresignHTTP(ctx context.Context, cr aws.Credentials, r *http.Request, payloadHash, service, region string,
	t time.Time, optFns ...func(*v4.SignerOptions)) (string, http.Header, error) {
	return w.inner.PresignHTTP(ctx, cr, r, payloadHash, service, region, t.UTC().Truncate(w.window), optFns...)
}

// DownloadDisposition is the Content-Disposition that saves a download as
// name: attachment, with an RFC 2231 encoding for non-ASCII names.
func DownloadDisposition(name string) string {
	return mime.FormatMediaType("attachment", map[string]string{"filename": name})
}
