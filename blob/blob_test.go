package blob_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/blob"
	"github.com/bonzofenix/appkit/blob/blobtest"
)

// stores runs fn against every backend.
func stores(t *testing.T, fn func(t *testing.T, st blob.Store)) {
	t.Run("mem", func(t *testing.T) { fn(t, blob.NewMem()) })
	t.Run("local", func(t *testing.T) {
		l, err := blob.NewLocal(filepath.Join(t.TempDir(), "files"))
		if err != nil {
			t.Fatal(err)
		}
		fn(t, l)
	})
	t.Run("s3", func(t *testing.T) {
		s, _ := blobtest.New(t)
		fn(t, s)
	})
}

// read returns what rc holds, or the error as text so a comparison fails.
func read(rc io.ReadCloser, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return "error: " + err.Error()
	}
	return string(b)
}

func TestStoreContract(t *testing.T) {
	stores(t, func(t *testing.T, st blob.Store) {
		ctx := t.Context()
		_, isLocal := st.(*blob.Local)
		body := "0123456789abcdefghij"
		sha := blob.SumHex([]byte(body))
		key := "originals/" + sha + ".epub"

		if _, ok, err := st.Head(ctx, key); ok || err != nil {
			t.Fatalf("head before put = %v, %v", ok, err)
		}
		if _, err := st.Get(ctx, key); !errors.Is(err, blob.ErrNotFound) {
			t.Errorf("get absent = %v", err)
		}
		if _, err := st.GetRange(ctx, key, "bytes=0-1"); !errors.Is(err, blob.ErrNotFound) {
			t.Errorf("range absent = %v", err)
		}
		// A reader that is not a ReadSeeker, of known size.
		if err := st.Put(ctx, key, struct{ io.Reader }{strings.NewReader(body)}, int64(len(body)), "application/epub+zip", sha); err != nil {
			t.Fatal(err)
		}
		info, ok, err := st.Head(ctx, key)
		if !ok || err != nil || info.Size != int64(len(body)) || info.Key != key {
			t.Fatalf("head = %+v %v %v", info, ok, err)
		}
		if !isLocal && (info.SHA256 != sha || info.ContentType != "application/epub+zip") {
			t.Errorf("metadata = %+v", info)
		}
		if info.Modified.IsZero() {
			t.Error("no modification time")
		}
		if got := read(st.Get(ctx, key)); got != body {
			t.Errorf("get = %q", got)
		}

		for _, c := range []struct {
			hdr, want, crange string
			status            int
		}{
			{"", body, "", 200},
			{"bytes=0-3", "0123", "bytes 0-3/20", 206},
			{"bytes=18-", "ij", "bytes 18-19/20", 206},
			{"bytes=-3", "hij", "bytes 17-19/20", 206},
			{"bytes=15-99", "fghij", "bytes 15-19/20", 206},
			{"bytes=0-1,4-5", body, "", 200}, // several ranges: ignored, as S3 does
			{"items=0-1", body, "", 200},
		} {
			obj, err := st.GetRange(ctx, key, c.hdr)
			if err != nil {
				t.Errorf("range %q: %v", c.hdr, err)
				continue
			}
			got := read(obj.Body, nil)
			if got != c.want || obj.ContentRange != c.crange || obj.Status != c.status || obj.ContentLength != int64(len(c.want)) {
				t.Errorf("range %q = %q %q %d len %d", c.hdr, got, obj.ContentRange, obj.Status, obj.ContentLength)
			}
		}
		if _, err := st.GetRange(ctx, key, "bytes=20-"); !errors.Is(err, blob.ErrInvalidRange) {
			t.Errorf("range past the end = %v", err)
		}

		// Unknown size, replacing the object.
		if err := st.Put(ctx, key, strings.NewReader("new"), -1, "text/plain", ""); err != nil {
			t.Fatal(err)
		}
		if got := read(st.Get(ctx, key)); got != "new" {
			t.Errorf("after replace = %q", got)
		}
		if err := st.Put(ctx, "short", strings.NewReader("abc"), 10, "", ""); err == nil {
			t.Error("a body shorter than its size was stored")
		}

		// Copy keeps metadata; awkward key characters survive.
		odd := "notes/Tango & Vals/¿Qué? 100% +1.md"
		if err := st.Put(ctx, odd, strings.NewReader("vals"), 4, "text/markdown", blob.SumHex([]byte("vals"))); err != nil {
			t.Fatal(err)
		}
		if err := st.Copy(ctx, odd, "archive/"+odd); err != nil {
			t.Fatal(err)
		}
		if got := read(st.Get(ctx, "archive/"+odd)); got != "vals" {
			t.Errorf("copy = %q", got)
		}
		if ci, _, _ := st.Head(ctx, "archive/"+odd); !isLocal && ci.SHA256 != blob.SumHex([]byte("vals")) {
			t.Errorf("copy lost the sha256: %+v", ci)
		}
		if err := st.Copy(ctx, "nope", "x"); !errors.Is(err, blob.ErrNotFound) {
			t.Errorf("copy absent = %v", err)
		}

		list, err := st.List(ctx, "notes/")
		if err != nil || len(list) != 1 || list[0].Key != odd || list[0].Size != 4 {
			t.Errorf("list = %+v, %v", list, err)
		}
		all, _ := st.List(ctx, "")
		if len(all) != 3 || all[0].Key != "archive/"+odd {
			t.Errorf("list all = %+v", all)
		}

		if err := st.Delete(ctx, "never-there"); err != nil {
			t.Errorf("delete absent = %v", err)
		}
		refused, err := st.DeleteMany(ctx, []string{key, odd, "never-there"})
		if err != nil || len(refused) != 0 {
			t.Errorf("delete many = %v, %v", refused, err)
		}
		if left, _ := st.List(ctx, ""); len(left) != 1 {
			t.Errorf("left after delete = %+v", left)
		}
		if err := st.Delete(ctx, "archive/"+odd); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := st.Head(ctx, "archive/"+odd); ok {
			t.Error("deleted object still there")
		}
	})
}

func TestVerify(t *testing.T) {
	stores(t, func(t *testing.T, st blob.Store) {
		ctx := t.Context()
		data := []byte("a photo off the camera")
		sha := blob.SumHex(data)
		if _, err := blob.Verify(ctx, st, "k", int64(len(data)), sha); !errors.Is(err, blob.ErrNotFound) {
			t.Errorf("absent = %v", err)
		}
		st.Put(ctx, "k", bytes.NewReader(data[:5]), 5, "", "")
		if _, err := blob.Verify(ctx, st, "k", int64(len(data)), sha); !errors.Is(err, blob.ErrSizeMismatch) {
			t.Errorf("partial = %v", err)
		}
		// No recorded sha256: the bytes are hashed.
		st.Put(ctx, "k", bytes.NewReader(data), int64(len(data)), "", "")
		if info, err := blob.Verify(ctx, st, "k", int64(len(data)), strings.ToUpper(sha)); err != nil || info.SHA256 != sha {
			t.Errorf("rehash = %+v, %v", info, err)
		}
		if _, err := blob.Verify(ctx, st, "k", -1, blob.SumHex([]byte("other"))); !errors.Is(err, blob.ErrHashMismatch) {
			t.Errorf("other bytes = %v", err)
		}
		if _, err := blob.Verify(ctx, st, "k", int64(len(data)), ""); err != nil {
			t.Errorf("size only = %v", err)
		}
	})
	// A recorded sha256 is compared without reading the object.
	m := blob.NewMem()
	m.Put(t.Context(), "k", strings.NewReader("x"), 1, "", blob.SumHex([]byte("claimed")))
	if _, err := blob.Verify(t.Context(), m, "k", 1, blob.SumHex([]byte("x"))); !errors.Is(err, blob.ErrHashMismatch) {
		t.Errorf("recorded mismatch = %v", err)
	}
	m.Corrupt = true
	m.Put(t.Context(), "c", strings.NewReader("xyz"), 3, "", "")
	if _, err := blob.Verify(t.Context(), m, "c", 3, blob.SumHex([]byte("xyz"))); !errors.Is(err, blob.ErrHashMismatch) {
		t.Errorf("corrupted = %v", err)
	}
}

func TestPresignedPutThenVerify(t *testing.T) {
	s, bucket := blobtest.New(t)
	ctx := t.Context()
	data := bytes.Repeat([]byte("RAF"), 1000)
	sha := blob.SumHex(data)
	key := blob.ContentKey("original", sha, ".RAF", true)

	up, err := s.PresignPut(ctx, key, "image/x-fujifilm-raf", 30*time.Minute, sha)
	if err != nil {
		t.Fatal(err)
	}
	if up.Method != http.MethodPut || up.Header.Get("Content-Type") != "image/x-fujifilm-raf" ||
		up.Header.Get("X-Amz-Meta-Sha256") != sha || up.Header.Get("Host") != "" {
		t.Fatalf("presigned put = %+v", up)
	}
	if !strings.HasPrefix(up.URL, bucket.URL) || !strings.Contains(up.URL, "X-Amz-Signature=") {
		t.Fatalf("url = %s", up.URL)
	}
	send := func(h http.Header, body []byte) int {
		req, _ := http.NewRequest(up.Method, up.URL, bytes.NewReader(body))
		req.Header = h.Clone()
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	// Without the signed metadata header the bucket refuses.
	partial := up.Header.Clone()
	partial.Del("X-Amz-Meta-Sha256")
	if code := send(partial, data); code != http.StatusForbidden {
		t.Errorf("upload without the signed sha header = %d", code)
	}
	// A client that dies halfway: verification catches it.
	if code := send(up.Header, data[:100]); code != http.StatusOK {
		t.Fatalf("upload = %d", code)
	}
	if _, err := blob.Verify(ctx, s, key, int64(len(data)), sha); !errors.Is(err, blob.ErrSizeMismatch) {
		t.Errorf("partial upload verified: %v", err)
	}
	if code := send(up.Header, data); code != http.StatusOK {
		t.Fatalf("upload = %d", code)
	}
	info, err := blob.Verify(ctx, s, key, int64(len(data)), sha)
	if err != nil || info.SHA256 != sha || info.ContentType != "image/x-fujifilm-raf" {
		t.Fatalf("verify = %+v, %v", info, err)
	}
	if bucket.Object(key) == nil || !strings.HasPrefix(key, "original/"+sha[:2]+"/"+sha[2:4]+"/") {
		t.Errorf("stored under %v", bucket.Keys())
	}

	// An expired URL is refused.
	old, _ := s.PresignPut(ctx, "late", "text/plain", time.Second, "")
	time.Sleep(2100 * time.Millisecond)
	req, _ := http.NewRequest(http.MethodPut, old.URL, strings.NewReader("x"))
	req.Header = old.Header
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusForbidden {
		t.Errorf("expired upload = %v, %v", res.StatusCode, err)
	}
}

func TestPresignedGetWithDownloadName(t *testing.T) {
	s, _ := blobtest.New(t)
	ctx := t.Context()
	s.Put(ctx, "originals/abc.epub", strings.NewReader("book"), 4, "application/epub+zip", "")
	u, err := s.PresignGet(ctx, "originals/abc.epub", 15*time.Minute, blob.WithDownloadName("Cien años.epub"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(b) != "book" {
		t.Fatalf("presigned get = %d %q", res.StatusCode, b)
	}
	if cd := res.Header.Get("Content-Disposition"); cd != "attachment; filename*=utf-8''Cien%20a%C3%B1os.epub" {
		t.Errorf("Content-Disposition = %q", cd)
	}
	plain, _ := s.PresignGet(ctx, "originals/abc.epub", time.Minute)
	if strings.Contains(plain, "response-content-disposition") {
		t.Error("a plain presigned GET asks for a download")
	}
	if u, _ := blob.NewMem().PresignGet(ctx, "k", time.Minute, blob.WithDownloadName("a b")); u != "mem://k?download=a+b" {
		t.Errorf("mem presign = %q", u)
	}
	if _, err := (&blob.Local{Dir: t.TempDir()}).PresignGet(ctx, "k", time.Minute); !errors.Is(err, blob.ErrNotPresignable) {
		t.Errorf("local presign = %v", err)
	}
	if _, err := (&blob.Local{Dir: t.TempDir()}).PresignPut(ctx, "k", "", time.Minute, ""); !errors.Is(err, blob.ErrNotPresignable) {
		t.Errorf("local presign put = %v", err)
	}
}

func TestMultipartUploads(t *testing.T) {
	const part = 5 << 20
	data := make([]byte, 2*part+12345)
	for i := range data {
		data[i] = byte(i * 7)
	}
	sha := blob.SumHex(data)
	for name, mk := range map[string]func() (io.Reader, int64){
		"readerAt":     func() (io.Reader, int64) { return bytes.NewReader(data), int64(len(data)) },
		"stream":       func() (io.Reader, int64) { return struct{ io.Reader }{bytes.NewReader(data)}, int64(len(data)) },
		"unknown size": func() (io.Reader, int64) { return struct{ io.Reader }{bytes.NewReader(data)}, -1 },
	} {
		t.Run(name, func(t *testing.T) {
			s, bucket := blobtest.New(t, blob.WithPartSize(part), blob.WithConcurrency(3))
			body, size := mk()
			if err := s.Put(t.Context(), "video/x.mp4", body, size, "video/mp4", sha); err != nil {
				t.Fatal(err)
			}
			o := bucket.Object("video/x.mp4")
			if o == nil || !bytes.Equal(o.Data, data) || o.ContentType != "video/mp4" || o.Meta["sha256"] != sha {
				t.Fatalf("stored %v", bucket.Keys())
			}
			var parts int
			for _, r := range bucket.Requests() {
				if strings.Contains(r, "partNumber=") {
					parts++
				}
			}
			if parts != 3 || bucket.Uploads() != 0 {
				t.Errorf("%d parts, %d open uploads", parts, bucket.Uploads())
			}
		})
	}

	t.Run("exact multiple of unknown size", func(t *testing.T) {
		s, bucket := blobtest.New(t, blob.WithPartSize(part))
		even := data[:2*part]
		if err := s.Put(t.Context(), "k", struct{ io.Reader }{bytes.NewReader(even)}, -1, "", ""); err != nil {
			t.Fatal(err)
		}
		if o := bucket.Object("k"); o == nil || !bytes.Equal(o.Data, even) {
			t.Error("bytes differ")
		}
	})

	t.Run("a failed part aborts", func(t *testing.T) {
		s, bucket := blobtest.New(t, blob.WithPartSize(part))
		bucket.Fail = func(r *http.Request) int {
			if r.URL.Query().Get("partNumber") == "2" {
				return http.StatusInternalServerError
			}
			return 0
		}
		if err := s.Put(t.Context(), "k", bytes.NewReader(data), int64(len(data)), "", ""); err == nil {
			t.Fatal("a failed part reported success")
		}
		if bucket.Object("k") != nil || bucket.Uploads() != 0 {
			t.Errorf("after failure: keys %v, %d open uploads", bucket.Keys(), bucket.Uploads())
		}
	})

	t.Run("a short body aborts", func(t *testing.T) {
		s, bucket := blobtest.New(t, blob.WithPartSize(part))
		if err := s.Put(t.Context(), "k", struct{ io.Reader }{bytes.NewReader(data)}, int64(len(data))+1, "", ""); err == nil {
			t.Fatal("a short body reported success")
		}
		if bucket.Object("k") != nil || bucket.Uploads() != 0 {
			t.Errorf("after failure: keys %v, %d open uploads", bucket.Keys(), bucket.Uploads())
		}
	})

	t.Run("PutFile", func(t *testing.T) {
		s, bucket := blobtest.New(t, blob.WithPartSize(part))
		path := filepath.Join(t.TempDir(), "clip.mp4")
		os.WriteFile(path, data, 0o600)
		if err := blob.PutFile(t.Context(), s, "video/clip.mp4", path, "video/mp4", ""); err != nil {
			t.Fatal(err)
		}
		if o := bucket.Object("video/clip.mp4"); o == nil || len(o.Data) != len(data) {
			t.Error("file not stored")
		}
		if got, _ := blob.HashFile(path); got != sha {
			t.Errorf("HashFile = %s", got)
		}
		if err := blob.PutFile(t.Context(), s, "d", t.TempDir(), "", ""); err == nil {
			t.Error("a directory was uploaded")
		}
	})

	if _, err := blob.Open(blob.Config{Bucket: "b", AccessKey: "a", SecretKey: "s"}, blob.WithPartSize(1<<20)); err == nil {
		t.Error("a part size below 5 MiB was accepted")
	}
}

func TestS3Errors(t *testing.T) {
	s, bucket := blobtest.New(t)
	ctx := t.Context()
	s.Put(ctx, "k", strings.NewReader("x"), 1, "", "")

	// A bucket outage is an error, never "absent".
	bucket.Fail = func(*http.Request) int { return http.StatusServiceUnavailable }
	if _, ok, err := s.Head(ctx, "k"); err == nil || ok {
		t.Errorf("head during an outage = %v, %v", ok, err)
	}
	if _, err := s.Get(ctx, "k"); err == nil || errors.Is(err, blob.ErrNotFound) {
		t.Errorf("get during an outage = %v", err)
	}
	bucket.Fail = nil

	// Batch deletes report what the bucket refused, in batches of 1000.
	var keys []string
	for i := range 1500 {
		keys = append(keys, "notes/"+strings.Repeat("n", i%7)+string(rune('a'+i%26))+"-"+time.Duration(i).String())
	}
	keys = append(keys, "locked/one")
	for _, k := range keys {
		bucket.PutObject(k, []byte("."), "", nil)
	}
	bucket.RefuseDelete = "locked/"
	refused, err := s.DeleteMany(ctx, keys)
	if err != nil || len(refused) != 1 || refused[0] != "locked/one" {
		t.Errorf("refused = %v, %v", refused, err)
	}
	var batches int
	for _, r := range bucket.Requests() {
		if strings.HasPrefix(r, "POST /test-bucket?delete") {
			batches++
		}
	}
	if batches != 2 {
		t.Errorf("%d DeleteObjects calls, want 2", batches)
	}

	// Listings follow pagination.
	bucket.PageSize = 2
	for _, k := range []string{"p/1", "p/2", "p/3", "p/4", "p/5"} {
		bucket.PutObject(k, []byte(k), "", nil)
	}
	list, err := s.List(ctx, "p/")
	if err != nil || len(list) != 5 || list[4].Key != "p/5" || list[0].Size != 3 {
		t.Errorf("paged list = %+v, %v", list, err)
	}
}

func TestServeDownload(t *testing.T) {
	ctx := context.Background()
	// From a bucket: a redirect to a presigned URL saving under the name.
	s, _ := blobtest.New(t)
	s.Put(ctx, "originals/a.epub", strings.NewReader("book"), 4, "", "")
	rec := httptest.NewRecorder()
	if err := blob.ServeDownload(rec, httptest.NewRequest("GET", "/api/books/1/download", nil), s, "originals/a.epub",
		blob.DownloadOptions{Filename: "Rayuela.epub"}); err != nil {
		t.Fatal(err)
	}
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || !strings.Contains(loc, "response-content-disposition=attachment") ||
		!strings.Contains(loc, "X-Amz-Expires=900") {
		t.Errorf("bucket download = %d %s", rec.Code, loc)
	}

	// From disk: streamed, with ranges.
	l, _ := blob.NewLocal(t.TempDir())
	l.Put(ctx, "originals/a.epub", strings.NewReader("0123456789"), 10, "", "")
	rec = httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("Range", "bytes=2-4")
	if err := blob.ServeDownload(rec, r, l, "originals/a.epub", blob.DownloadOptions{Filename: "a.epub", ContentType: "application/epub+zip"}); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "234" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename=a.epub` ||
		rec.Header().Get("Content-Type") != "application/epub+zip" {
		t.Errorf("local download = %d %q %v", rec.Code, rec.Body, rec.Header())
	}

	// Absent: nothing written, ErrNotFound returned.
	rec = httptest.NewRecorder()
	if err := blob.ServeDownload(rec, httptest.NewRequest("GET", "/x", nil), l, "nope", blob.DownloadOptions{}); !errors.Is(err, blob.ErrNotFound) ||
		rec.Body.Len() != 0 || len(rec.Header()) != 0 {
		t.Errorf("absent = %v, wrote %d %v", err, rec.Code, rec.Header())
	}
}

func TestServeRange(t *testing.T) {
	s, _ := blobtest.New(t)
	ctx := t.Context()
	s.Put(ctx, "audio/a.mp3", strings.NewReader("ID3-audio-bytes"), 15, "", "")
	get := func(method, rng string) (*httptest.ResponseRecorder, error) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/audio/a.mp3", nil)
		if rng != "" {
			r.Header.Set("Range", rng)
		}
		return rec, blob.ServeRange(rec, r, s, "audio/a.mp3", "audio/mpeg")
	}
	rec, err := get("GET", "bytes=4-8")
	if err != nil || rec.Code != 206 || rec.Body.String() != "audio" || rec.Header().Get("Content-Range") != "bytes 4-8/15" ||
		rec.Header().Get("Content-Type") != "audio/mpeg" || rec.Header().Get("Accept-Ranges") != "bytes" || rec.Header().Get("Content-Length") != "5" {
		t.Errorf("range = %v %d %q %v", err, rec.Code, rec.Body, rec.Header())
	}
	if rec, err := get("GET", ""); err != nil || rec.Code != 200 || rec.Body.Len() != 15 {
		t.Errorf("whole = %v %d", err, rec.Code)
	}
	if rec, err := get("HEAD", ""); err != nil || rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("head = %v %d %d", err, rec.Code, rec.Body.Len())
	}
	if rec, err := get("GET", "bytes=99-"); !errors.Is(err, blob.ErrInvalidRange) || rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("unsatisfiable = %v (wrote %d)", err, rec.Body.Len())
	}
}

func TestParseRange(t *testing.T) {
	for _, c := range []struct {
		h          string
		size       int64
		start, end int64
		ok         bool
		err        bool
	}{
		{"bytes=0-0", 10, 0, 0, true, false},
		{"bytes=5-", 10, 5, 9, true, false},
		{"bytes=-4", 10, 6, 9, true, false},
		{"bytes=-40", 10, 0, 9, true, false},
		{"bytes=3-100", 10, 3, 9, true, false},
		{"bytes=10-", 10, 0, 0, false, true},
		{"bytes=-0", 10, 0, 0, false, true},
		{"bytes=-1", 0, 0, 0, false, true},
		{"bytes=5-2", 10, 0, 0, false, false},
		{"bytes=x-2", 10, 0, 0, false, false},
		{"bytes=-", 10, 0, 0, false, false},
		{"bytes=1-2,3-4", 10, 0, 0, false, false},
		{"", 10, 0, 0, false, false},
	} {
		s, e, ok, err := blob.ParseRange(c.h, c.size)
		if s != c.start || e != c.end || ok != c.ok || (err != nil) != c.err {
			t.Errorf("ParseRange(%q, %d) = %d %d %v %v", c.h, c.size, s, e, ok, err)
		}
	}
}

func TestKeys(t *testing.T) {
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, c := range []struct{ got, want string }{
		// tangotracker's ContentKey, WebKey; phototracker's OriginalKey, ThumbKey; booktracker's originals.
		{blob.ContentKey("video", sha, ".mp4", false), "video/" + sha + ".mp4"},
		{blob.ContentKey("video", sha, ".web.mp4", false), "video/" + sha + ".web.mp4"},
		{blob.ContentKey("original", sha, ".RAF", true), "original/e3/b0/" + sha + ".raf"},
		{blob.ContentKey("thumb/", sha, ".jpg", true), "thumb/e3/b0/" + sha + ".jpg"},
		{blob.ContentKey("originals", sha, "epub", false), "originals/" + sha + ".epub"},
		{blob.ContentKey("x", "ab", "", true), "x/ab"},
	} {
		if c.got != c.want {
			t.Errorf("ContentKey = %s, want %s", c.got, c.want)
		}
	}
	for _, bad := range []string{"", "/abs", "a/../b", "..", "a/./b", `a\b`, "a\x00b"} {
		if blob.CheckKey(bad) == nil {
			t.Errorf("CheckKey(%q) passed", bad)
		}
		l := &blob.Local{Dir: t.TempDir()}
		if err := l.Put(t.Context(), bad, strings.NewReader("x"), 1, "", ""); err == nil {
			t.Errorf("Local stored %q", bad)
		}
	}
	if blob.CheckKey("disk/a..b/c.stl") != nil {
		t.Error("CheckKey refused a name with dots")
	}
	if got := blob.SumHex(nil); got != sha {
		t.Errorf("SumHex = %s", got)
	}
}

func TestConfig(t *testing.T) {
	env := map[string]string{"BUCKET": "shared", "R2_3D_BUCKET": "prints", "ACCESS_KEY_ID": "a", "SECRET_ACCESS_KEY": "s", "REGION": "auto"}
	get := func(k string) string { return env[k] }
	if c := blob.ConfigFromEnv(get, "R2_3D_"); c.Bucket != "prints" || c.AccessKey != "a" || c.Region != "auto" || !c.Configured() {
		t.Errorf("prefixed = %+v", c)
	}
	if c := blob.ConfigFromEnv(get); c.Bucket != "shared" {
		t.Errorf("plain = %+v", c)
	}
	if (blob.Config{Bucket: "b"}).Configured() {
		t.Error("a bucket without keys counts as configured")
	}
	if _, err := blob.Open(blob.Config{}); err == nil {
		t.Error("opened an unconfigured bucket")
	}
	path := filepath.Join(t.TempDir(), "env")
	os.WriteFile(path, []byte("# secrets\nexport BUCKET=\"b\"\nENDPOINT = 'https://x.example'\n\nnot a line\n"), 0o600)
	look, err := blob.LoadEnvFile(path)
	if err != nil || look("BUCKET") != "b" || look("ENDPOINT") != "https://x.example" || look("not a line") != "" {
		t.Errorf("env file = %v %q %q", err, look("BUCKET"), look("ENDPOINT"))
	}
	if _, err := blob.LoadEnvFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing env file loaded")
	}
}

func TestMemKnobs(t *testing.T) {
	m := blob.NewMem()
	m.FailPut = "bad"
	if err := m.Put(t.Context(), "a/bad/b", strings.NewReader("x"), 1, "", ""); err == nil {
		t.Error("FailPut ignored")
	}
	m.RefuseDelete = "keep"
	m.Put(t.Context(), "keep/1", strings.NewReader("x"), 1, "", "")
	if refused, _ := m.DeleteMany(t.Context(), []string{"keep/1"}); len(refused) != 1 {
		t.Error("RefuseDelete ignored")
	}
	up, _ := m.PresignPut(t.Context(), "k", "text/plain", time.Minute, "abc")
	if up.URL != "mem://k" || up.Header.Get("X-Amz-Meta-Sha256") != "abc" {
		t.Errorf("mem presign put = %+v", up)
	}
}
