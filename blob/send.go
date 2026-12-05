package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Send streams exactly size bytes of body to a presigned upload, with its
// signed headers, and returns the sha256 (hex) of what it sent. Nothing is
// buffered: the body is hashed as it goes, so a server can relay a client's
// file to the bucket (gigs' relay) without holding it.
//
// The bucket checks what was signed: with SignChecksum it refuses bytes whose
// sha256 is not the one signed. Errors are typed where a caller acts on them:
//
//   - ErrHashMismatch: the bucket refused the bytes (BadDigest,
//     XAmzContentSHA256Mismatch), or it accepted bytes whose sha256 is not the
//     signed checksum (a store that does not check; delete the object).
//   - ErrSizeMismatch: body ended before size bytes or ran past them, or the
//     bucket answered IncompleteBody.
//   - an error wrapping the body's own read error, when reading body failed
//     (a client that cut its upload).
//
// Errors never carry the URL: a presigned URL is a credential until it
// expires. client nil means http.DefaultClient.
func Send(ctx context.Context, client *http.Client, up *PresignedPut, body io.Reader, size int64) (string, error) {
	if up == nil {
		return "", errors.New("blob: send: no upload")
	}
	if size < 0 {
		return "", errors.New("blob: send: the size must be known (a presigned PUT needs a Content-Length)")
	}
	if client == nil {
		client = http.DefaultClient
	}
	method := up.Method
	if method == "" {
		method = http.MethodPut
	}
	sr := &sendReader{r: body, h: sha256.New()}
	var reqBody io.Reader = sr
	if size == 0 {
		// An empty upload: still make sure the body is empty.
		var one [1]byte
		if n, _ := io.ReadFull(sr, one[:]); n > 0 {
			return "", fmt.Errorf("%w: body is longer than 0 bytes", ErrSizeMismatch)
		}
		if err := sr.readErr(); err != nil {
			return "", fmt.Errorf("blob: send: read body: %w", err)
		}
		reqBody = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, up.URL, reqBody)
	if err != nil {
		return "", errors.New("blob: send: bad upload URL")
	}
	req.ContentLength = size
	for k, vs := range up.Header {
		if strings.EqualFold(k, "Host") || len(vs) == 0 {
			continue
		}
		req.Header.Set(k, strings.Join(vs, ","))
	}
	resp, err := client.Do(req)
	st := sr.state()
	n, sum, rerr, eof := st.n, st.sum, st.err, st.eof
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // url.Error's text holds the URL
		}
		switch {
		case rerr != nil:
			return "", fmt.Errorf("blob: send: read body: %w", rerr)
		case n > size || (eof && n < size):
			return "", fmt.Errorf("%w: body was %d bytes, not %d", ErrSizeMismatch, n, size)
		}
		return "", fmt.Errorf("blob: send: %w", err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode/100 != 2 {
		code := ""
		if m := s3Code.FindSubmatch(msg); m != nil {
			code = string(m[1])
		}
		switch code {
		case "BadDigest", "XAmzContentSHA256Mismatch":
			return "", fmt.Errorf("%w: the bucket refused the bytes (%s)", ErrHashMismatch, code)
		case "IncompleteBody":
			return "", fmt.Errorf("%w: the bucket got fewer bytes than %d (%s)", ErrSizeMismatch, size, code)
		}
		if code != "" {
			code = " " + code
		}
		return "", fmt.Errorf("blob: send: HTTP %d%s", resp.StatusCode, code)
	}
	if size > 0 && n != size {
		return "", fmt.Errorf("%w: body was %d bytes, not %d", ErrSizeMismatch, n, size)
	}
	if size == 0 {
		sum = SumHex(nil)
	}
	if want := up.Header.Get("X-Amz-Checksum-Sha256"); want != "" && checksumHex(want) != sum {
		return sum, fmt.Errorf("%w: sent %s, the upload was signed for %s", ErrHashMismatch, sum, checksumHex(want))
	}
	return sum, nil
}

var s3Code = regexp.MustCompile(`<Code>([A-Za-z0-9]{1,64})</Code>`)

// sendReader counts and hashes what the transport reads. The transport may
// still be reading after Do returns on an error, hence the lock.
type sendReader struct {
	mu  sync.Mutex
	r   io.Reader
	h   hash.Hash
	n   int64
	err error
	eof bool
}

type sendState struct {
	n   int64
	sum string
	err error
	eof bool
}

func (s *sendReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > 0 {
		s.h.Write(p[:n])
		s.n += int64(n)
	}
	switch {
	case err == io.EOF:
		s.eof = true
	case err != nil && s.err == nil:
		s.err = err
	}
	return n, err
}

func (s *sendReader) readErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *sendReader) state() sendState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sendState{n: s.n, sum: hex.EncodeToString(s.h.Sum(nil)), err: s.err, eof: s.eof}
}
