package blob

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// DownloadOptions configures ServeDownload.
type DownloadOptions struct {
	// Filename is what the browser saves the file as. "" serves it without
	// Content-Disposition (a cover image shown inline).
	Filename string
	// ContentType is sent when the bytes are streamed. "" means
	// application/octet-stream.
	ContentType string
	// TTL is the presigned URL's lifetime. Zero means 15 minutes
	// (booktracker's).
	TTL time.Duration
}

// ServeDownload sends the browser to a presigned URL for key, or, from a
// store that cannot presign (Local), streams the bytes itself. This is
// booktracker's download path.
//
// It writes nothing when it returns an error, so the caller answers in its
// own format: errors.Is(err, ErrNotFound) when the object is absent.
func ServeDownload(w http.ResponseWriter, r *http.Request, st Store, key string, o DownloadOptions) error {
	ttl := o.TTL
	if ttl == 0 {
		ttl = 15 * time.Minute
	}
	var opts []GetOption
	if o.Filename != "" {
		opts = append(opts, WithDownloadName(o.Filename))
	}
	url, err := st.PresignGet(r.Context(), key, ttl, opts...)
	if err == nil {
		http.Redirect(w, r, url, http.StatusFound)
		return nil
	}
	if !errors.Is(err, ErrNotPresignable) {
		return err
	}
	rc, err := st.Get(r.Context(), key)
	if err != nil {
		return err
	}
	defer rc.Close()
	ct := o.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if o.Filename != "" {
		w.Header().Set("Content-Disposition", DownloadDisposition(o.Filename))
	}
	// A file on disk can serve ranges and conditional requests itself.
	if rs, ok := rc.(io.ReadSeeker); ok {
		var mod time.Time
		if f, ok := rc.(interface{ Stat() (os.FileInfo, error) }); ok {
			if fi, err := f.Stat(); err == nil {
				mod = fi.ModTime()
			}
		}
		http.ServeContent(w, r, "", mod, rs)
		return nil
	}
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, rc)
	}
	return nil
}

// ServeRange proxies key to the client, honouring its Range header, for a
// media element that cannot use a presigned URL (a cross-origin player needs
// CORS headers the bucket does not send). defaultType is sent when the object
// has no content type, or only a generic octet-stream one ("video/mp4",
// "audio/mpeg").
//
// It writes nothing when it returns an error: ErrNotFound, or
// ErrInvalidRange, which the caller answers with 416.
func ServeRange(w http.ResponseWriter, r *http.Request, st Store, key, defaultType string) error {
	obj, err := st.GetRange(r.Context(), key, r.Header.Get("Range"))
	if err != nil {
		return err
	}
	defer obj.Body.Close()
	ct := obj.ContentType
	if ct == "" || ct == "application/octet-stream" || ct == "binary/octet-stream" {
		// Better a sane type than letting the browser sniff: an untyped
		// video is one of the ways playback silently fails.
		ct = defaultType
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Accept-Ranges", "bytes")
	if obj.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(obj.ContentLength, 10))
	}
	if obj.ContentRange != "" {
		h.Set("Content-Range", obj.ContentRange)
	}
	w.WriteHeader(obj.Status)
	if r.Method == http.MethodHead {
		return nil
	}
	_, _ = io.Copy(w, obj.Body)
	return nil
}

// ParseRange resolves a Range header against an object of size bytes, the
// way S3 does: one "bytes=" range is honoured; a malformed header or several
// ranges are ignored (whole object, ok=false); a range starting past the end
// is ErrInvalidRange.
func ParseRange(header string, size int64) (start, end int64, ok bool, err error) {
	spec, found := strings.CutPrefix(strings.TrimSpace(header), "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, 0, false, nil
	}
	a, b, found := strings.Cut(strings.TrimSpace(spec), "-")
	if !found {
		return 0, 0, false, nil
	}
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case a == "" && b == "":
		return 0, 0, false, nil
	case a == "": // the last b bytes
		n, perr := strconv.ParseInt(b, 10, 64)
		if perr != nil || n < 0 {
			return 0, 0, false, nil
		}
		if n == 0 {
			return 0, 0, false, ErrInvalidRange
		}
		if size == 0 {
			return 0, 0, false, ErrInvalidRange
		}
		return max(size-n, 0), size - 1, true, nil
	}
	s, perr := strconv.ParseInt(a, 10, 64)
	if perr != nil || s < 0 {
		return 0, 0, false, nil
	}
	e := size - 1
	if b != "" {
		if e, perr = strconv.ParseInt(b, 10, 64); perr != nil || e < s {
			return 0, 0, false, nil
		}
		e = min(e, size-1)
	}
	if s >= size {
		return 0, 0, false, ErrInvalidRange
	}
	return s, e, true, nil
}

func contentRange(start, end, size int64) string {
	return fmt.Sprintf("bytes %d-%d/%d", start, end, size)
}
