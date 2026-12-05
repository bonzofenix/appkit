package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Local keeps objects as files under a directory: booktracker's store when
// no bucket is configured. It cannot presign, so handlers stream instead
// (ServeDownload does). It records no sha256 or content type.
type Local struct {
	Dir string
}

var _ Store = (*Local)(nil)

// NewLocal returns a store rooted at dir, creating it if absent.
func NewLocal(dir string) (*Local, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("blob: create %s: %w", dir, err)
	}
	return &Local{Dir: dir}, nil
}

// path maps a key to a file, refusing any key that would escape Dir. Keys
// are built by the app, so a refusal is a bug, not an attack foiled -- but
// a bug that would otherwise read or overwrite arbitrary files.
func (l *Local) path(key string) (string, error) {
	if err := CheckKey(key); err != nil {
		return "", err
	}
	clean := filepath.Clean(filepath.FromSlash(key))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("blob: bad key %q", key)
	}
	return filepath.Join(l.Dir, clean), nil
}

const tmpPrefix = ".put-"

func (l *Local) Head(_ context.Context, key string) (Info, bool, error) {
	p, err := l.path(key)
	if err != nil {
		return Info{}, false, err
	}
	fi, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return Info{}, false, nil
	}
	if err != nil {
		return Info{}, false, fmt.Errorf("blob: head %s: %w", key, err)
	}
	return Info{Key: key, Size: fi.Size(), Modified: fi.ModTime()}, true, nil
}

// Put writes via a temporary file and a rename, so a crash mid-write never
// leaves a truncated object under the real key.
func (l *Local) Put(_ context.Context, key string, r io.Reader, size int64, _, _ string) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("blob: put %s: %w", key, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), tmpPrefix+"*")
	if err != nil {
		return fmt.Errorf("blob: put %s: %w", key, err)
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	n, err := io.Copy(tmp, r)
	if err != nil {
		tmp.Close()
		return fmt.Errorf("blob: put %s: %w", key, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("blob: put %s: %w", key, err)
	}
	if size >= 0 && n != size {
		return fmt.Errorf("blob: put %s: body was %d bytes, not %d", key, n, size)
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return fmt.Errorf("blob: put %s: %w", key, err)
	}
	return nil
}

// Get returns the *os.File, an io.ReadSeeker, so a handler can serve ranges.
func (l *Local) Get(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := l.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	return f, err
}

func (l *Local) GetRange(ctx context.Context, key, rangeHeader string) (*Object, error) {
	rc, err := l.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	f := rc.(*os.File)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	o, err := rangeObject(f, fi.Size(), "", rangeHeader)
	if err != nil {
		f.Close()
		return nil, err
	}
	o.Body = struct {
		io.Reader
		io.Closer
	}{o.Body, f}
	return o, nil
}

func (l *Local) Delete(_ context.Context, key string) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: delete %s: %w", key, err)
	}
	return nil
}

func (l *Local) DeleteMany(ctx context.Context, keys []string) ([]string, error) {
	for _, k := range keys {
		if err := l.Delete(ctx, k); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (l *Local) Copy(ctx context.Context, src, dst string) error {
	rc, err := l.Get(ctx, src)
	if err != nil {
		return err
	}
	defer rc.Close()
	return l.Put(ctx, dst, rc, -1, "", "")
}

func (l *Local) List(_ context.Context, prefix string) ([]Info, error) {
	var out []Info
	err := filepath.WalkDir(l.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), tmpPrefix) {
			return nil
		}
		rel, err := filepath.Rel(l.Dir, p)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, Info{Key: key, Size: fi.Size(), Modified: fi.ModTime()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("blob: list %s: %w", prefix, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (l *Local) PresignGet(context.Context, string, time.Duration, ...GetOption) (string, error) {
	return "", ErrNotPresignable
}

func (l *Local) PresignPut(context.Context, string, string, time.Duration, string, ...PutOption) (*PresignedPut, error) {
	return nil, ErrNotPresignable
}

// Receive writes r to key, checking its sha256 against wantSHA (hex; ""
// skips the check) and refusing more than max bytes (-1: no limit), and
// returns how many bytes it read. Nothing lands under key unless every
// check passed: the body goes to a temporary file, is synced, and is renamed
// into place (mode 0644). ErrTooLarge over the cap, ErrHashMismatch for
// other bytes. This is gigs' Disk.Receive, for an upload that comes through
// the app (PUT /api/audio/<name> without a bucket).
func (l *Local) Receive(_ context.Context, key string, r io.Reader, wantSHA string, max int64) (int64, error) {
	dst, err := l.path(key)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, fmt.Errorf("blob: put %s: %w", key, err)
	}
	f, err := os.CreateTemp(filepath.Dir(dst), tmpPrefix+"*")
	if err != nil {
		return 0, fmt.Errorf("blob: put %s: %w", key, err)
	}
	defer os.Remove(f.Name()) // no-op after the rename
	h := sha256.New()
	src := r
	if max >= 0 {
		src = io.LimitReader(r, max+1)
	}
	n, err := io.Copy(io.MultiWriter(f, h), src)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return n, fmt.Errorf("blob: write %s: %w", key, err)
	case max >= 0 && n > max:
		return n, fmt.Errorf("%w: %s is over %d bytes", ErrTooLarge, key, max)
	case wantSHA != "" && hex.EncodeToString(h.Sum(nil)) != strings.ToLower(wantSHA):
		return n, fmt.Errorf("%w: %s", ErrHashMismatch, key)
	}
	_ = os.Chmod(f.Name(), 0o644)
	if err := os.Rename(f.Name(), dst); err != nil {
		return n, fmt.Errorf("blob: put %s: %w", key, err)
	}
	return n, nil
}

// SweepTemp removes the temporary files of writes a crash cut short (Put and
// Receive write aside and rename) that are older than age.
func (l *Local) SweepTemp(now time.Time, age time.Duration) {
	_ = filepath.WalkDir(l.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), tmpPrefix) {
			return nil
		}
		if fi, err := d.Info(); err == nil && now.Sub(fi.ModTime()) > age {
			_ = os.Remove(p)
		}
		return nil
	})
}
