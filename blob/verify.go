package blob

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrSizeMismatch: the object is not the size the client announced --
	// typically a PUT that failed halfway. Re-upload it.
	ErrSizeMismatch = errors.New("blob: object is the wrong size")
	// ErrHashMismatch: the object's bytes (or its recorded sha256) are not
	// what the client announced.
	ErrHashMismatch = errors.New("blob: object has the wrong sha256")
)

// Verify checks, after a client's upload, that the object at key is there
// and is what the client said it would be, rather than taking its word: a
// PUT that failed halfway or never happened would otherwise leave a record
// claiming bytes that are not there. (phototracker's confirm step.)
//
// size is checked when >= 0. sha256hex, when not empty, is compared with the
// sha256 recorded as metadata (signed into the URL by PresignPut, or written
// by Put) and with the checksum the bucket verified on upload
// (Info.ChecksumSHA256: SignChecksum, read by an S3 opened WithChecksumMode),
// whichever the object has; one with neither is downloaded and hashed, which
// costs a full read. ErrNotFound when the object is absent.
func Verify(ctx context.Context, st Store, key string, size int64, sha256hex string) (Info, error) {
	info, ok, err := st.Head(ctx, key)
	if err != nil {
		return Info{}, err
	}
	if !ok {
		return Info{}, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if size >= 0 && info.Size != size {
		return info, fmt.Errorf("%w: %s is %d bytes, want %d", ErrSizeMismatch, key, info.Size, size)
	}
	if sha256hex == "" {
		return info, nil
	}
	want := strings.ToLower(sha256hex)
	if info.SHA256 != "" && strings.ToLower(info.SHA256) != want {
		return info, fmt.Errorf("%w: %s records %s, want %s", ErrHashMismatch, key, info.SHA256, want)
	}
	if info.ChecksumSHA256 != "" && info.ChecksumSHA256 != want {
		return info, fmt.Errorf("%w: %s was checked against %s, want %s", ErrHashMismatch, key, info.ChecksumSHA256, want)
	}
	if info.SHA256 != "" || info.ChecksumSHA256 != "" {
		return info, nil
	}
	rc, err := st.Get(ctx, key)
	if err != nil {
		return info, err
	}
	defer rc.Close()
	got, _, err := HashReader(rc)
	if err != nil {
		return info, fmt.Errorf("hash %s: %w", key, err)
	}
	if got != want {
		return info, fmt.Errorf("%w: %s hashes to %s, want %s", ErrHashMismatch, key, got, want)
	}
	info.SHA256 = got
	return info, nil
}
