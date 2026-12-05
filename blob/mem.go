package blob

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mem is an in-memory Store for tests (3d-models').
type Mem struct {
	mu    sync.Mutex
	Objs  map[string][]byte
	Meta  map[string]string // key -> sha256 metadata
	Types map[string]string // key -> content type
	mod   map[string]time.Time
	// FailPut makes Put fail for keys containing it; Corrupt flips the first
	// byte of every write, to test verification. RefuseDelete makes
	// DeleteMany refuse keys containing it.
	FailPut      string
	Corrupt      bool
	RefuseDelete string
}

var _ Store = (*Mem)(nil)

// NewMem returns an empty Mem.
func NewMem() *Mem {
	return &Mem{Objs: map[string][]byte{}, Meta: map[string]string{}, Types: map[string]string{}, mod: map[string]time.Time{}}
}

func (m *Mem) info(key string) Info {
	return Info{Key: key, Size: int64(len(m.Objs[key])), SHA256: m.Meta[key], ContentType: m.Types[key], Modified: m.mod[key]}
}

func (m *Mem) Head(_ context.Context, key string) (Info, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Objs[key]; !ok {
		return Info{}, false, nil
	}
	return m.info(key), true, nil
}

func (m *Mem) Put(_ context.Context, key string, body io.Reader, size int64, contentType, sha string) error {
	if m.FailPut != "" && strings.Contains(key, m.FailPut) {
		return io.ErrUnexpectedEOF
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if size >= 0 && int64(len(b)) != size {
		return io.ErrUnexpectedEOF
	}
	if m.Corrupt && len(b) > 0 {
		b[0] ^= 0xff
	}
	m.mu.Lock()
	m.Objs[key], m.Meta[key], m.Types[key], m.mod[key] = b, sha, contentType, time.Now()
	m.mu.Unlock()
	return nil
}

func (m *Mem) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.Objs[key]
	if !ok {
		return nil, ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *Mem) GetRange(_ context.Context, key, rangeHeader string) (*Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.Objs[key]
	if !ok {
		return nil, ErrNotFound
	}
	return rangeObject(bytes.NewReader(b), int64(len(b)), m.Types[key], rangeHeader)
}

// rangeObject serves a ReaderAt of size bytes as GetRange would.
func rangeObject(r io.ReaderAt, size int64, contentType, rangeHeader string) (*Object, error) {
	start, end, ok, err := ParseRange(rangeHeader, size)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &Object{Body: io.NopCloser(io.NewSectionReader(r, 0, size)), ContentType: contentType,
			ContentLength: size, Status: http.StatusOK}, nil
	}
	n := end - start + 1
	return &Object{Body: io.NopCloser(io.NewSectionReader(r, start, n)), ContentType: contentType,
		ContentLength: n, ContentRange: contentRange(start, end, size), Status: http.StatusPartialContent}, nil
}

func (m *Mem) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	m.remove(key)
	m.mu.Unlock()
	return nil
}

func (m *Mem) remove(key string) {
	delete(m.Objs, key)
	delete(m.Meta, key)
	delete(m.Types, key)
	delete(m.mod, key)
}

func (m *Mem) DeleteMany(_ context.Context, keys []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var refused []string
	for _, k := range keys {
		if m.RefuseDelete != "" && strings.Contains(k, m.RefuseDelete) {
			refused = append(refused, k)
			continue
		}
		m.remove(k)
	}
	return refused, nil
}

func (m *Mem) Copy(_ context.Context, src, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.Objs[src]
	if !ok {
		return ErrNotFound
	}
	m.Objs[dst], m.Meta[dst], m.Types[dst], m.mod[dst] = append([]byte(nil), b...), m.Meta[src], m.Types[src], time.Now()
	return nil
}

func (m *Mem) List(_ context.Context, prefix string) ([]Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Info
	for k := range m.Objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, m.info(k))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// PresignGet returns "mem://<key>", with ?download=<name> for a download
// name. Nothing can fetch it; tests compare it.
func (m *Mem) PresignGet(_ context.Context, key string, _ time.Duration, opts ...GetOption) (string, error) {
	u := "mem://" + key
	if o := applyGet(opts); o.downloadName != "" {
		u += "?download=" + url.QueryEscape(o.downloadName)
	}
	return u, nil
}

// PresignPut returns "mem://<key>" and the headers an S3 upload would need.
// A test plays the client by calling Put itself.
func (m *Mem) PresignPut(_ context.Context, key, contentType string, ttl time.Duration, sha string, opts ...PutOption) (*PresignedPut, error) {
	o := applyPut(opts)
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	if o.cacheControl != "" {
		h.Set("Cache-Control", o.cacheControl)
	}
	switch {
	case o.checksum:
		sum, err := checksumOf(sha)
		if err != nil {
			return nil, err
		}
		h.Set("X-Amz-Checksum-Sha256", sum)
	case sha != "":
		h.Set("X-Amz-Meta-Sha256", sha)
	}
	return &PresignedPut{URL: "mem://" + key, Method: http.MethodPut, Header: h, Expires: time.Now().Add(ttl)}, nil
}
