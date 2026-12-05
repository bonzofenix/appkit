// Package blobtest is an in-process S3 endpoint for tests: enough of the API
// for blob.S3 -- PUT, GET with Range, HEAD, DELETE, batch delete, copy,
// ListObjectsV2 with pagination, multipart uploads -- and for a client
// following a presigned URL, whose signed headers and expiry it checks.
// Like R2 it checks an x-amz-checksum-sha256 sent with a PUT (400 BadDigest
// for other bytes) and returns it on HEAD/GET with x-amz-checksum-mode:
// ENABLED, and it stores and serves Cache-Control. It does not verify
// signatures.
package blobtest

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/blob"
)

// Object is one stored object.
type Object struct {
	Data        []byte
	ContentType string
	Meta        map[string]string // user metadata, lower-case keys without x-amz-meta-
	Modified    time.Time
	// CacheControl is the Cache-Control the object was stored with.
	CacheControl string
	// ChecksumSHA256 is the base64 x-amz-checksum-sha256 the PUT carried
	// (and the fake checked), "" for none.
	ChecksumSHA256 string
}

type upload struct {
	key          string
	contentType  string
	cacheControl string
	meta         map[string]string
	parts        map[int][]byte
}

// Bucket is the fake's state.
type Bucket struct {
	Name string
	// URL is the endpoint; presigned URLs start with it.
	URL string
	// PageSize caps a listing page (default 1000), to exercise pagination.
	PageSize int
	// RefuseDelete makes a batch delete report keys containing it as
	// AccessDenied.
	RefuseDelete string
	// Fail, when set, is asked about every request; a non-zero status is
	// returned instead of serving it.
	Fail func(r *http.Request) int
	// Now is the fake's clock for presigned URL expiry (default time.Now).
	Now func() time.Time

	mu       sync.Mutex
	objects  map[string]*Object
	uploads  map[string]*upload
	nextID   int
	requests []string
}

// New starts a fake bucket and returns a blob.S3 pointed at it, plus the
// bucket to inspect. opts go to blob.Open after the fake's own.
func New(t testing.TB, opts ...blob.Option) (*blob.S3, *Bucket) {
	t.Helper()
	b := &Bucket{Name: "test-bucket", objects: map[string]*Object{}, uploads: map[string]*upload{}}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	b.URL = srv.URL
	s, err := blob.Open(blob.Config{Bucket: b.Name, Endpoint: srv.URL, Region: "auto",
		AccessKey: "test", SecretKey: "test"}, append([]blob.Option{blob.WithPathStyle()}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return s, b
}

// Object returns a copy of the object at key, or nil.
func (b *Bucket) Object(key string) *Object {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.objects[key]
	if !ok {
		return nil
	}
	c := *o
	c.Data = append([]byte(nil), o.Data...)
	return &c
}

// Keys lists the stored keys in order.
func (b *Bucket) Keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for k := range b.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Uploads is how many multipart uploads are open (neither completed nor
// aborted).
func (b *Bucket) Uploads() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.uploads)
}

// Requests lists "METHOD /path?query" for every request served.
func (b *Bucket) Requests() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.requests...)
}

// PutObject stores an object directly.
func (b *Bucket) PutObject(key string, data []byte, contentType string, meta map[string]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[key] = &Object{Data: data, ContentType: contentType, Meta: meta, Modified: time.Now().UTC()}
}

func etag(data []byte) string {
	sum := md5.Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func xmlError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
}

func writeXML(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(v)
}

// body reads a request body, undoing aws-chunked framing if the SDK used it.
func body(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") &&
		!strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		return raw, nil
	}
	var out bytes.Buffer
	br := bufio.NewReader(bytes.NewReader(raw))
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("aws-chunked: %w", err)
		}
		sizeHex, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		n, err := strconv.ParseInt(sizeHex, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("aws-chunked size %q: %w", line, err)
		}
		if n == 0 {
			return out.Bytes(), nil
		}
		if _, err := io.CopyN(&out, br, n); err != nil {
			return nil, err
		}
		if _, err := br.ReadString('\n'); err != nil {
			return nil, err
		}
	}
}

// presignOK checks a presigned request's expiry and that every signed
// header was sent, which is what makes a real bucket refuse an upload
// without its signed Content-Type or metadata.
func (b *Bucket) presignOK(r *http.Request) bool {
	q := r.URL.Query()
	if q.Get("X-Amz-Signature") == "" {
		return true
	}
	signedAt, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
	if err != nil {
		return false
	}
	secs, _ := strconv.Atoi(q.Get("X-Amz-Expires"))
	now := time.Now()
	if b.Now != nil {
		now = b.Now()
	}
	if now.After(signedAt.Add(time.Duration(secs) * time.Second)) {
		return false
	}
	for _, h := range strings.Split(q.Get("X-Amz-SignedHeaders"), ";") {
		if h != "" && h != "host" && r.Header.Get(h) == "" {
			return false
		}
	}
	return true
}

func meta(h http.Header) map[string]string {
	m := map[string]string{}
	for k, vs := range h {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-amz-meta-") && len(vs) > 0 {
			m[strings.TrimPrefix(lk, "x-amz-meta-")] = vs[0]
		}
	}
	return m
}

func (b *Bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.requests = append(b.requests, r.Method+" "+r.URL.RequestURI())
	b.mu.Unlock()
	if b.Fail != nil {
		if code := b.Fail(r); code != 0 {
			xmlError(w, code, "InjectedFailure")
			return
		}
	}
	if !b.presignOK(r) {
		xmlError(w, http.StatusForbidden, "AccessDenied")
		return
	}
	path := r.URL.Path
	if !strings.HasPrefix(path, "/"+b.Name) {
		xmlError(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	key := strings.TrimPrefix(strings.TrimPrefix(path, "/"+b.Name), "/")
	q := r.URL.Query()

	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2":
		b.list(w, q)
	case key == "" && r.Method == http.MethodPost && q.Has("delete"):
		b.deleteMany(w, r)
	case r.Method == http.MethodPost && q.Has("uploads"):
		b.nextID++
		id := fmt.Sprintf("upload-%d", b.nextID)
		b.uploads[id] = &upload{key: key, contentType: r.Header.Get("Content-Type"), cacheControl: r.Header.Get("Cache-Control"),
			meta: meta(r.Header), parts: map[int][]byte{}}
		writeXML(w, struct {
			XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket   string
			Key      string
			UploadId string
		}{Bucket: b.Name, Key: key, UploadId: id})
	case r.Method == http.MethodPut && q.Has("uploadId"):
		u, ok := b.uploads[q.Get("uploadId")]
		if !ok {
			xmlError(w, http.StatusNotFound, "NoSuchUpload")
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		data, err := body(r)
		if err != nil {
			xmlError(w, http.StatusBadRequest, "IncompleteBody")
			return
		}
		u.parts[n] = data
		w.Header().Set("ETag", etag(data))
	case r.Method == http.MethodPost && q.Has("uploadId"):
		b.complete(w, r, key, q.Get("uploadId"))
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(b.uploads, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
		b.copy(w, r, key)
	case r.Method == http.MethodPut:
		data, err := body(r)
		if err != nil {
			xmlError(w, http.StatusBadRequest, "IncompleteBody")
			return
		}
		o := &Object{Data: data, ContentType: r.Header.Get("Content-Type"), Meta: meta(r.Header), Modified: time.Now().UTC(),
			CacheControl: r.Header.Get("Cache-Control")}
		if want := r.Header.Get("X-Amz-Checksum-Sha256"); want != "" {
			sum := sha256.Sum256(data)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				xmlError(w, http.StatusBadRequest, "BadDigest")
				return
			}
			o.ChecksumSHA256 = want
		}
		b.objects[key] = o
		w.Header().Set("ETag", etag(data))
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		b.get(w, r, key)
	case r.Method == http.MethodDelete:
		delete(b.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		xmlError(w, http.StatusNotImplemented, "NotImplemented")
	}
}

func (b *Bucket) get(w http.ResponseWriter, r *http.Request, key string) {
	o, ok := b.objects[key]
	if !ok {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		xmlError(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	h := w.Header()
	if o.ContentType != "" {
		h.Set("Content-Type", o.ContentType)
	}
	for k, v := range o.Meta {
		h.Set("X-Amz-Meta-"+k, v)
	}
	if o.CacheControl != "" {
		h.Set("Cache-Control", o.CacheControl)
	}
	if o.ChecksumSHA256 != "" && strings.EqualFold(r.Header.Get("X-Amz-Checksum-Mode"), "ENABLED") {
		h.Set("X-Amz-Checksum-Sha256", o.ChecksumSHA256)
	}
	h.Set("ETag", etag(o.Data))
	h.Set("Last-Modified", o.Modified.Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	q := r.URL.Query()
	if v := q.Get("response-content-disposition"); v != "" {
		h.Set("Content-Disposition", v)
	}
	if v := q.Get("response-content-type"); v != "" {
		h.Set("Content-Type", v)
	}
	data, status := o.Data, http.StatusOK
	if rg := r.Header.Get("Range"); rg != "" && r.Method == http.MethodGet {
		size := int64(len(o.Data))
		start, end, ok, err := blob.ParseRange(rg, size)
		if err != nil {
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
			xmlError(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")
			return
		}
		if ok {
			data = o.Data[start : end+1]
			h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
			status = http.StatusPartialContent
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (b *Bucket) copy(w http.ResponseWriter, r *http.Request, dst string) {
	src, err := url.PathUnescape(strings.TrimPrefix(r.Header.Get("X-Amz-Copy-Source"), "/"))
	if err != nil {
		xmlError(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	srcKey, found := strings.CutPrefix(src, b.Name+"/")
	o, ok := b.objects[srcKey]
	if !found || !ok {
		xmlError(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	c := *o
	c.Data = append([]byte(nil), o.Data...)
	c.Modified = time.Now().UTC()
	b.objects[dst] = &c
	writeXML(w, struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		ETag         string
		LastModified string
	}{ETag: etag(c.Data), LastModified: c.Modified.Format(time.RFC3339)})
}

func (b *Bucket) complete(w http.ResponseWriter, r *http.Request, key, id string) {
	u, ok := b.uploads[id]
	if !ok {
		xmlError(w, http.StatusNotFound, "NoSuchUpload")
		return
	}
	var req struct {
		Parts []struct {
			PartNumber int
			ETag       string
		} `xml:"Part"`
	}
	raw, _ := io.ReadAll(r.Body)
	if err := xml.Unmarshal(raw, &req); err != nil || len(req.Parts) == 0 {
		xmlError(w, http.StatusBadRequest, "MalformedXML")
		return
	}
	var data []byte
	for i, p := range req.Parts {
		part, ok := u.parts[p.PartNumber]
		if !ok || p.PartNumber != i+1 || p.ETag != etag(part) {
			xmlError(w, http.StatusBadRequest, "InvalidPart")
			return
		}
		data = append(data, part...)
	}
	delete(b.uploads, id)
	b.objects[key] = &Object{Data: data, ContentType: u.contentType, Meta: u.meta, Modified: time.Now().UTC(),
		CacheControl: u.cacheControl}
	writeXML(w, struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		Bucket  string
		Key     string
		ETag    string
	}{Bucket: b.Name, Key: key, ETag: etag(data)})
}

func (b *Bucket) list(w http.ResponseWriter, q url.Values) {
	prefix := q.Get("prefix")
	var keys []string
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) && k > q.Get("continuation-token") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	page := b.PageSize
	if page <= 0 {
		page = 1000
	}
	type content struct {
		Key          string
		Size         int64
		LastModified string
		ETag         string
	}
	res := struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Name                  string
		Prefix                string
		KeyCount              int
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		Contents              []content
	}{Name: b.Name, Prefix: prefix}
	if len(keys) > page {
		res.IsTruncated = true
		res.NextContinuationToken = keys[page-1]
		keys = keys[:page]
	}
	for _, k := range keys {
		o := b.objects[k]
		res.Contents = append(res.Contents, content{Key: k, Size: int64(len(o.Data)),
			LastModified: o.Modified.Format(time.RFC3339), ETag: etag(o.Data)})
	}
	res.KeyCount = len(res.Contents)
	writeXML(w, res)
}

func (b *Bucket) deleteMany(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Objects []struct{ Key string } `xml:"Object"`
		Quiet   bool
	}
	raw, _ := io.ReadAll(r.Body)
	if err := xml.Unmarshal(raw, &req); err != nil {
		xmlError(w, http.StatusBadRequest, "MalformedXML")
		return
	}
	type delErr struct {
		Key, Code, Message string
	}
	res := struct {
		XMLName xml.Name `xml:"DeleteResult"`
		Deleted []struct{ Key string }
		Error   []delErr
	}{}
	for _, o := range req.Objects {
		if b.RefuseDelete != "" && strings.Contains(o.Key, b.RefuseDelete) {
			res.Error = append(res.Error, delErr{Key: o.Key, Code: "AccessDenied", Message: "Access Denied"})
			continue
		}
		delete(b.objects, o.Key)
		if !req.Quiet {
			res.Deleted = append(res.Deleted, struct{ Key string }{o.Key})
		}
	}
	writeXML(w, res)
}
