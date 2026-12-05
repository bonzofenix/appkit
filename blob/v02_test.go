package blob_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bonzofenix/appkit/blob"
	"github.com/bonzofenix/appkit/blob/blobtest"
)

// gigsCache is the Cache-Control gigs stores with every audio object.
const gigsCache = "private, max-age=31536000, immutable"

// put plays the client of a presigned upload.
func put(t *testing.T, up *blob.PresignedPut, body []byte, headers map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(up.Method, up.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// TestPresignPutChecksum is gigs' TestPresignPut: the sha256 and the cache
// policy are signed in, the bucket refuses other bytes and missing headers,
// and the URL expires.
func TestPresignPutChecksum(t *testing.T) {
	ctx := context.Background()
	st, bucket := blobtest.New(t, blob.WithChecksumMode())
	payload := bytes.Repeat([]byte("la la "), 500)
	sha := blob.SumHex(payload)

	up, err := st.PresignPut(ctx, "audio/a.mp3", "audio/mpeg", time.Hour, sha,
		blob.SignChecksum(), blob.SignCacheControl(gigsCache))
	if err != nil {
		t.Fatal(err)
	}
	h := up.Headers()
	for _, k := range []string{"Content-Type", "Cache-Control", "X-Amz-Checksum-Sha256"} {
		if h[k] == "" {
			t.Errorf("header %s not in the signed set: %v", k, h)
		}
	}
	if h["X-Amz-Meta-Sha256"] != "" {
		t.Errorf("checksum upload also signs metadata: %v", h)
	}
	if !strings.Contains(up.URL, "X-Amz-Signature=") || !strings.Contains(up.URL, "x-amz-checksum-sha256") {
		t.Errorf("url: %s", up.URL)
	}
	if d := time.Until(up.Expires); d < 59*time.Minute || d > time.Hour {
		t.Errorf("expires in %s", d)
	}

	if c := put(t, up, []byte("other bytes"), h); c != 400 || bucket.Object("audio/a.mp3") != nil {
		t.Errorf("other bytes: %d", c)
	}
	if c := put(t, up, payload, map[string]string{"Content-Type": "audio/mpeg"}); c != 403 {
		t.Errorf("without the signed headers: %d", c)
	}
	if c := put(t, up, payload, h); c != 200 {
		t.Fatalf("upload: %d", c)
	}
	o := bucket.Object("audio/a.mp3")
	if o == nil || o.CacheControl != gigsCache || len(o.Meta) != 0 {
		t.Fatalf("stored: %+v", o)
	}
	info, ok, err := st.Head(ctx, "audio/a.mp3")
	if !ok || err != nil || info.ChecksumSHA256 != sha || info.SHA256 != "" || info.Size != int64(len(payload)) {
		t.Errorf("head: %+v %v %v", info, ok, err)
	}
	// Verify takes the bucket's checksum without downloading.
	before := len(bucket.Requests())
	if _, err := blob.Verify(ctx, st, "audio/a.mp3", int64(len(payload)), sha); err != nil {
		t.Errorf("verify: %v", err)
	}
	for _, r := range bucket.Requests()[before:] {
		if strings.HasPrefix(r, "GET ") {
			t.Errorf("verify downloaded: %s", r)
		}
	}
	if _, err := blob.Verify(ctx, st, "audio/a.mp3", int64(len(payload)), blob.SumHex([]byte("x"))); !errors.Is(err, blob.ErrHashMismatch) {
		t.Errorf("verify with another sha: %v", err)
	}

	if _, err := st.PresignPut(ctx, "k", "audio/mpeg", time.Hour, "xyz", blob.SignChecksum()); err == nil {
		t.Error("a bad sha256 was signed")
	}
	if _, err := st.PresignPut(ctx, "k", "audio/mpeg", time.Hour, "", blob.SignChecksum()); err == nil {
		t.Error("SignChecksum without a sha256 was signed")
	}

	bucket.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if c := put(t, up, payload, h); c != 403 {
		t.Errorf("expired url: %d", c)
	}
}

// Without WithChecksumMode Head asks for nothing new (v0.1's request), and
// without SignChecksum PresignPut is v0.1's.
func TestV01Defaults(t *testing.T) {
	ctx := context.Background()
	st, bucket := blobtest.New(t)
	up, err := st.PresignPut(ctx, "k", "text/plain", time.Hour, blob.SumHex([]byte("hi")))
	if err != nil {
		t.Fatal(err)
	}
	if up.Header.Get("X-Amz-Meta-Sha256") == "" || up.Header.Get("X-Amz-Checksum-Sha256") != "" || up.Header.Get("Cache-Control") != "" {
		t.Errorf("v0.1 presign headers changed: %v", up.Header)
	}
	if c := put(t, up, []byte("hi"), up.Headers()); c != 200 {
		t.Fatal(c)
	}
	var checksumAsked bool
	bucket.Fail = func(r *http.Request) int {
		if r.Header.Get("X-Amz-Checksum-Mode") != "" {
			checksumAsked = true
		}
		return 0
	}
	if info, ok, err := st.Head(ctx, "k"); !ok || err != nil || info.ChecksumSHA256 != "" || info.SHA256 != blob.SumHex([]byte("hi")) {
		t.Errorf("head: %+v %v %v", info, ok, err)
	}
	if checksumAsked {
		t.Error("Head sent x-amz-checksum-mode without WithChecksumMode")
	}
	if o := bucket.Object("k"); o.CacheControl != "" {
		t.Errorf("cache control: %q", o.CacheControl)
	}
}

func TestMemPresignPutOptions(t *testing.T) {
	m := blob.NewMem()
	sha := blob.SumHex([]byte("x"))
	up, err := m.PresignPut(context.Background(), "k", "audio/mpeg", time.Minute, sha, blob.SignChecksum(), blob.SignCacheControl(gigsCache))
	if err != nil {
		t.Fatal(err)
	}
	h := up.Headers()
	if h["Cache-Control"] != gigsCache || h["X-Amz-Checksum-Sha256"] == "" || h["X-Amz-Meta-Sha256"] != "" || up.Expires.IsZero() {
		t.Errorf("mem headers: %v %v", h, up.Expires)
	}
	if _, err := m.PresignPut(context.Background(), "k", "audio/mpeg", time.Minute, "nope", blob.SignChecksum()); err == nil {
		t.Error("bad sha signed")
	}
}

// TestPresignGetWindow is gigs' TestPresignGet: one URL per window, valid
// for two, and Range works on it.
func TestPresignGetWindow(t *testing.T) {
	ctx := context.Background()
	st, _ := blobtest.New(t, blob.WithCacheControl(gigsCache))
	payload := bytes.Repeat([]byte("0123456789"), 10)
	if err := st.Put(ctx, "a.mp3", bytes.NewReader(payload), int64(len(payload)), "audio/mpeg", ""); err != nil {
		t.Fatal(err)
	}
	a, err := st.PresignGet(ctx, "a.mp3", 2*time.Hour, blob.WithWindow(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a plain presign would now sign another second
	b, err := st.PresignGet(ctx, "a.mp3", 2*time.Hour, blob.WithWindow(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("two URLs in one window:\n%s\n%s", a, b)
	}
	if !strings.Contains(a, "X-Amz-Expires=7200") {
		t.Errorf("expiry: %s", a)
	}
	start := time.Now().UTC().Truncate(time.Hour).Format("20060102T150405Z")
	if !strings.Contains(a, "X-Amz-Date="+start) {
		t.Errorf("not signed at the window's start %s: %s", start, a)
	}
	req, _ := http.NewRequest("GET", a, nil)
	req.Header.Set("Range", "bytes=0-9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || !bytes.Equal(body, payload[:10]) || resp.Header.Get("Content-Type") != "audio/mpeg" ||
		resp.Header.Get("Cache-Control") != gigsCache {
		t.Errorf("ranged get: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if _, err := st.PresignGet(ctx, "a.mp3", time.Hour, blob.WithWindow(time.Hour)); err == nil {
		t.Error("a ttl that does not outlast the window was signed")
	}
	// Mem ignores the window.
	if u, err := blob.NewMem().PresignGet(ctx, "a.mp3", time.Hour, blob.WithWindow(time.Hour)); err != nil || u != "mem://a.mp3" {
		t.Errorf("mem: %q %v", u, err)
	}
}

func TestKeyPrefix(t *testing.T) {
	ctx := context.Background()
	st, bucket := blobtest.New(t, blob.WithKeyPrefix("audio/"), blob.WithChecksumMode(), blob.WithCacheControl(gigsCache))
	if st.KeyPrefix() != "audio/" {
		t.Fatal(st.KeyPrefix())
	}
	bucket.PutObject("other/x", []byte("not ours"), "", nil)
	if err := st.Put(ctx, "a.mp3", strings.NewReader("aaa"), 3, "audio/mpeg", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, "b.mp3", strings.NewReader("bbbb"), -1, "audio/mpeg", ""); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(bucket.Keys(), ","); got != "audio/a.mp3,audio/b.mp3,other/x" {
		t.Fatalf("bucket keys: %s", got)
	}
	if o := bucket.Object("audio/a.mp3"); o.CacheControl != gigsCache {
		t.Errorf("put cache control: %q", o.CacheControl)
	}
	infos, err := st.List(ctx, "")
	if err != nil || len(infos) != 2 || infos[0].Key != "a.mp3" || infos[1].Key != "b.mp3" || infos[1].Size != 4 {
		t.Fatalf("list: %+v %v", infos, err)
	}
	if infos, _ := st.List(ctx, "b"); len(infos) != 1 || infos[0].Key != "b.mp3" {
		t.Errorf("list b: %+v", infos)
	}
	if info, ok, err := st.Head(ctx, "a.mp3"); !ok || err != nil || info.Key != "a.mp3" || info.Size != 3 {
		t.Errorf("head: %+v %v %v", info, ok, err)
	}
	if got := read(st.Get(ctx, "a.mp3")); got != "aaa" {
		t.Errorf("get: %s", got)
	}
	if o, err := st.GetRange(ctx, "b.mp3", "bytes=1-2"); err != nil || read(o.Body, nil) != "bb" {
		t.Errorf("range: %v", err)
	}
	if err := st.Copy(ctx, "a.mp3", "c.mp3"); err != nil || bucket.Object("audio/c.mp3") == nil {
		t.Errorf("copy: %v %v", err, bucket.Keys())
	}
	bucket.RefuseDelete = "c.mp3"
	refused, err := st.DeleteMany(ctx, []string{"b.mp3", "c.mp3"})
	if err != nil || len(refused) != 1 || refused[0] != "c.mp3" || bucket.Object("audio/b.mp3") != nil {
		t.Errorf("delete many: %v %v %v", refused, err, bucket.Keys())
	}
	if err := st.Delete(ctx, "a.mp3"); err != nil || bucket.Object("audio/a.mp3") != nil {
		t.Errorf("delete: %v", err)
	}
	u, err := st.PresignGet(ctx, "c.mp3", time.Hour)
	if err != nil || !strings.Contains(u, "/audio/c.mp3?") {
		t.Errorf("presign get: %s %v", u, err)
	}
	up, err := st.PresignPut(ctx, "d.mp3", "audio/mpeg", time.Hour, blob.SumHex([]byte("dd")), blob.SignChecksum())
	if err != nil || !strings.Contains(up.URL, "/audio/d.mp3?") {
		t.Fatalf("presign put: %v", err)
	}
	if c := put(t, up, []byte("dd"), up.Headers()); c != 200 || bucket.Object("audio/d.mp3") == nil {
		t.Errorf("presigned put under the prefix: %d", c)
	}
	if _, err := blob.Verify(ctx, st, "d.mp3", 2, blob.SumHex([]byte("dd"))); err != nil {
		t.Errorf("verify under the prefix: %v", err)
	}
	if _, err := st.Get(ctx, "nope"); !errors.Is(err, blob.ErrNotFound) || strings.Contains(err.Error(), "audio/") {
		t.Errorf("not found names the app's key: %v", err)
	}
}

// relay is what gigs' relay does: a presigned PUT, then Send.
func relay(t *testing.T, st *blob.S3, key string, sha string, body io.Reader, size int64) (string, error) {
	t.Helper()
	up, err := st.PresignPut(context.Background(), key, "audio/mpeg", time.Hour, sha, blob.SignChecksum(), blob.SignCacheControl(gigsCache))
	if err != nil {
		t.Fatal(err)
	}
	return blob.Send(context.Background(), nil, up, body, size)
}

func TestSend(t *testing.T) {
	payload := bytes.Repeat([]byte("relay me "), 20000) // 180 KB
	sha := blob.SumHex(payload)

	t.Run("ok", func(t *testing.T) {
		st, bucket := blobtest.New(t, blob.WithChecksumMode())
		got, err := relay(t, st, "a.mp3", sha, iotest.HalfReader(bytes.NewReader(payload)), int64(len(payload)))
		if err != nil || got != sha {
			t.Fatalf("send: %s %v", got, err)
		}
		o := bucket.Object("a.mp3")
		if o == nil || !bytes.Equal(o.Data, payload) || o.CacheControl != gigsCache || o.ContentType != "audio/mpeg" {
			t.Fatalf("stored: %+v", o)
		}
	})
	t.Run("other bytes", func(t *testing.T) {
		st, bucket := blobtest.New(t)
		other := bytes.Repeat([]byte("x"), len(payload))
		_, err := relay(t, st, "a.mp3", sha, bytes.NewReader(other), int64(len(other)))
		if !errors.Is(err, blob.ErrHashMismatch) || bucket.Object("a.mp3") != nil {
			t.Fatalf("send other bytes: %v", err)
		}
	})
	t.Run("short body", func(t *testing.T) {
		st, bucket := blobtest.New(t)
		_, err := relay(t, st, "a.mp3", sha, bytes.NewReader(payload[:100]), int64(len(payload)))
		if !errors.Is(err, blob.ErrSizeMismatch) || bucket.Object("a.mp3") != nil {
			t.Fatalf("short body: %v", err)
		}
	})
	t.Run("long body", func(t *testing.T) {
		st, bucket := blobtest.New(t)
		_, err := relay(t, st, "a.mp3", sha, bytes.NewReader(append(append([]byte(nil), payload...), 'x')), int64(len(payload)))
		if !errors.Is(err, blob.ErrSizeMismatch) {
			t.Fatalf("long body: %v", err)
		}
		_ = bucket
	})
	t.Run("body read fails", func(t *testing.T) {
		st, _ := blobtest.New(t)
		cut := errors.New("client went away")
		body := io.MultiReader(bytes.NewReader(payload[:1000]), iotest.ErrReader(cut))
		_, err := relay(t, st, "a.mp3", sha, body, int64(len(payload)))
		if !errors.Is(err, cut) {
			t.Fatalf("cut body: %v", err)
		}
	})
	t.Run("expired url, no URL in the error", func(t *testing.T) {
		st, bucket := blobtest.New(t)
		up, err := st.PresignPut(context.Background(), "a.mp3", "audio/mpeg", time.Hour, sha, blob.SignChecksum())
		if err != nil {
			t.Fatal(err)
		}
		bucket.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
		_, err = blob.Send(context.Background(), nil, up, bytes.NewReader(payload), int64(len(payload)))
		if err == nil || !strings.Contains(err.Error(), "HTTP 403 AccessDenied") || strings.Contains(err.Error(), "X-Amz") {
			t.Fatalf("expired: %v", err)
		}
	})
	t.Run("unreachable, no URL in the error", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		u := srv.URL + "/b/k?X-Amz-Signature=secret"
		srv.Close()
		_, err := blob.Send(context.Background(), nil, &blob.PresignedPut{URL: u, Method: "PUT"}, bytes.NewReader(payload), int64(len(payload)))
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "X-Amz") {
			t.Fatalf("unreachable: %v", err)
		}
	})
	t.Run("store that does not check", func(t *testing.T) {
		// A server that takes any bytes: Send still compares what it sent
		// with the signed checksum.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
		defer srv.Close()
		up, _ := blob.NewMem().PresignPut(context.Background(), "k", "audio/mpeg", time.Hour, sha, blob.SignChecksum())
		up.URL = srv.URL + "/k"
		other := bytes.Repeat([]byte("y"), 10)
		got, err := blob.Send(context.Background(), nil, up, bytes.NewReader(other), 10)
		if !errors.Is(err, blob.ErrHashMismatch) || got != blob.SumHex(other) {
			t.Fatalf("unchecked store: %s %v", got, err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		st, bucket := blobtest.New(t)
		empty := blob.SumHex(nil)
		got, err := relay(t, st, "e", empty, bytes.NewReader(nil), 0)
		if err != nil || got != empty || bucket.Object("e") == nil {
			t.Fatalf("empty: %s %v", got, err)
		}
		if _, err := relay(t, st, "e", empty, strings.NewReader("x"), 0); !errors.Is(err, blob.ErrSizeMismatch) {
			t.Fatalf("non-empty body for size 0: %v", err)
		}
	})
	t.Run("unknown size", func(t *testing.T) {
		if _, err := blob.Send(context.Background(), nil, &blob.PresignedPut{URL: "http://x"}, strings.NewReader("x"), -1); err == nil {
			t.Fatal("sent without a size")
		}
	})
}

// TestLocalReceive is gigs' TestDiskReceive.
func TestLocalReceive(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "audio")
	l, err := blob.NewLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("some audio bytes")
	sha := blob.SumHex(payload)

	n, err := l.Receive(ctx, "a.mp3", bytes.NewReader(payload), strings.ToUpper(sha), 1000)
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("receive: %d %v", n, err)
	}
	if got := read(l.Get(ctx, "a.mp3")); got != string(payload) {
		t.Errorf("stored: %s", got)
	}
	if fi, err := os.Stat(filepath.Join(dir, "a.mp3")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode: %v %v", fi.Mode(), err)
	}
	if _, err := l.Receive(ctx, "b.mp3", strings.NewReader("other"), sha, 1000); !errors.Is(err, blob.ErrHashMismatch) {
		t.Errorf("other bytes: %v", err)
	}
	if _, err := l.Receive(ctx, "b.mp3", bytes.NewReader(payload), sha, 5); !errors.Is(err, blob.ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if n, err := l.Receive(ctx, "c.mp3", bytes.NewReader(payload), "", -1); err != nil || n != int64(len(payload)) {
		t.Errorf("no checks: %d %v", n, err)
	}
	if n, err := l.Receive(ctx, "d.mp3", bytes.NewReader(payload), sha, int64(len(payload))); err != nil || n != int64(len(payload)) {
		t.Errorf("exactly the cap: %d %v", n, err)
	}
	cut := errors.New("cut")
	if _, err := l.Receive(ctx, "e.mp3", io.MultiReader(strings.NewReader("ab"), iotest.ErrReader(cut)), "", -1); !errors.Is(err, cut) {
		t.Errorf("cut: %v", err)
	}
	if _, err := l.Receive(ctx, "../x", bytes.NewReader(payload), "", -1); err == nil {
		t.Error("escaped the directory")
	}
	infos, _ := l.List(ctx, "")
	var keys []string
	for _, i := range infos {
		keys = append(keys, i.Key)
	}
	if strings.Join(keys, ",") != "a.mp3,c.mp3,d.mp3" {
		t.Errorf("only the good uploads landed, no leftovers: %v", keys)
	}

	// SweepTemp removes old leftovers only.
	old := filepath.Join(dir, ".put-old")
	fresh := filepath.Join(dir, ".put-fresh")
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(old, past, past)
	l.SweepTemp(time.Now(), time.Hour)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("old leftover kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh temp file removed")
	}
}

func TestVerifyChecksumAndMetadata(t *testing.T) {
	// An object with both a recorded sha256 and a bucket checksum must
	// match both.
	ctx := context.Background()
	st, _ := blobtest.New(t, blob.WithChecksumMode())
	data := []byte("both")
	up, err := st.PresignPut(ctx, "k", "", time.Hour, blob.SumHex([]byte("stale")))
	if err != nil {
		t.Fatal(err)
	}
	h := up.Headers()
	sum, _ := hex.DecodeString(blob.SumHex(data))
	h["X-Amz-Checksum-Sha256"] = base64.StdEncoding.EncodeToString(sum)
	if c := put(t, up, data, h); c != 200 {
		t.Fatal(c)
	}
	info, _, _ := st.Head(ctx, "k")
	if info.SHA256 == "" || info.ChecksumSHA256 != blob.SumHex(data) {
		t.Fatalf("head: %+v", info)
	}
	if _, err := blob.Verify(ctx, st, "k", 4, blob.SumHex(data)); !errors.Is(err, blob.ErrHashMismatch) {
		t.Errorf("stale metadata accepted: %v", err)
	}
}
