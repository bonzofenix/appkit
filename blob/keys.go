package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ContentKey names an object by the sha256 of its content:
// "<prefix>/<sha><ext>", or with shard "<prefix>/ab/cd/<sha><ext>". The
// extension is lower-cased and given a leading dot if it lacks one.
//
//	tangotracker  ContentKey("video", sha, ".mp4", false)      video/<sha>.mp4
//	phototracker  ContentKey("original", sha, ext, true)       original/ab/cd/<sha>.raf
//	booktracker   ContentKey("originals", sha, format, false)  originals/<sha>.epub
//
// Identity is the bytes: a rename changes nothing, and two copies of a file
// share one object.
func ContentKey(prefix, sha, ext string, shard bool) string {
	name := sha
	if shard && len(sha) >= 4 {
		name = sha[:2] + "/" + sha[2:4] + "/" + sha
	}
	ext = strings.ToLower(ext)
	if ext != "" && !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	return strings.TrimSuffix(prefix, "/") + "/" + name + ext
}

// CheckKey rejects keys that cannot safely map to a file: empty, absolute,
// with a ".." segment, a backslash or a NUL. Local enforces it; S3 and Mem
// accept any key, since existing objects must stay addressable.
func CheckKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.ContainsAny(key, "\x00\\") ||
		strings.Contains("/"+key+"/", "/../") || strings.Contains("/"+key+"/", "/./") {
		return fmt.Errorf("blob: bad key %q", key)
	}
	return nil
}

// SumHex is the sha256 of b in lower-case hex.
func SumHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// HashReader is the sha256 of everything r yields, in lower-case hex, and
// how many bytes that was.
func HashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// HashFile is the sha256 of a file's contents, in lower-case hex.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum, _, err := HashReader(f)
	if err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return sum, nil
}

// PutFile uploads a local file, in parts when it is large. sha256hex, when
// not empty, is stored as metadata.
func PutFile(ctx context.Context, st Store, key, path, contentType, sha256hex string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return errors.New("blob: " + path + " is a directory")
	}
	return st.Put(ctx, key, f, fi.Size(), contentType, sha256hex)
}
