package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// putMultipart uploads body in parts of s.partSize, s.concurrency at a time.
// first, when not nil, is the start of the body already read. With a known
// size and an io.ReaderAt (a file), parts are read in place rather than
// buffered.
//
// Checksums follow the SDK's upload manager, which tangotracker and
// booktracker used against R2: CRC32 declared at create, computed per part,
// echoed at complete.
func (s *S3) putMultipart(ctx context.Context, key string, body io.Reader, size int64, first []byte, contentType, sha string) error {
	if size > 0 && (size+s.partSize-1)/s.partSize > maxParts {
		return fmt.Errorf("%d bytes needs more than %d parts of %d", size, maxParts, s.partSize)
	}
	created, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: &s.bucket, Key: &key, ContentType: optString(contentType), Metadata: metadata(sha),
		CacheControl:      optString(s.cacheControl),
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
	})
	if err != nil {
		return fmt.Errorf("create multipart upload: %w", err)
	}
	uploadID := created.UploadId

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		parts    []types.CompletedPart
		firstErr error
		wg       sync.WaitGroup
		slots    = make(chan struct{}, s.concurrency)
	)
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		mu.Unlock()
	}
	failed := func() bool { mu.Lock(); defer mu.Unlock(); return firstErr != nil }

	send := func(num int32, part io.ReadSeeker, n int64) {
		defer wg.Done()
		defer func() { <-slots }()
		out, err := s.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: &s.bucket, Key: &key, UploadId: uploadID, PartNumber: aws.Int32(num),
			Body: part, ContentLength: aws.Int64(n), ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
		})
		if err != nil {
			fail(fmt.Errorf("part %d: %w", num, err))
			return
		}
		mu.Lock()
		parts = append(parts, types.CompletedPart{PartNumber: aws.Int32(num), ETag: out.ETag,
			ChecksumCRC32: out.ChecksumCRC32})
		mu.Unlock()
	}

	readerAt, inPlace := body.(io.ReaderAt)
	inPlace = inPlace && size >= 0 && first == nil
	if first != nil {
		body = io.MultiReader(bytes.NewReader(first), body)
	}
	var total int64
	for num := int32(1); !failed(); num++ {
		if num > maxParts {
			fail(fmt.Errorf("body needs more than %d parts of %d", maxParts, s.partSize))
			break
		}
		var part io.ReadSeeker
		var n int64
		switch {
		case inPlace:
			n = min(s.partSize, size-total)
			part = io.NewSectionReader(readerAt, total, n)
		default:
			want := s.partSize
			if size >= 0 {
				want = min(want, size-total)
			}
			buf := make([]byte, want)
			got, err := io.ReadFull(body, buf)
			if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
				fail(fmt.Errorf("read part %d: %w", num, err))
				break
			}
			part, n = bytes.NewReader(buf[:got]), int64(got)
		}
		if failed() {
			break
		}
		// An empty read ends the body, unless it is the only part (an empty
		// body of unknown size never gets here: Put sends it in one PUT).
		if n == 0 && num > 1 {
			break
		}
		total += n
		slots <- struct{}{}
		wg.Add(1)
		go send(num, part, n)
		if size >= 0 && total >= size {
			break
		}
		if size < 0 && n < s.partSize {
			break // a short read: the end of a body of unknown size
		}
	}
	wg.Wait()

	if firstErr == nil && size >= 0 && total != size {
		firstErr = fmt.Errorf("body was %d bytes, not the %d announced", total, size)
	}
	if firstErr == nil {
		sort.Slice(parts, func(i, j int) bool { return aws.ToInt32(parts[i].PartNumber) < aws.ToInt32(parts[j].PartNumber) })
		_, firstErr = s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: &s.bucket, Key: &key, UploadId: uploadID,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
		})
		if firstErr == nil {
			return nil
		}
		firstErr = fmt.Errorf("complete multipart upload: %w", firstErr)
	}
	// Abort, or the parts sit in the bucket, billed and invisible.
	actx, acancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer acancel()
	if _, err := s.client.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{
		Bucket: &s.bucket, Key: &key, UploadId: uploadID,
	}); err != nil {
		log.Printf("blob: abort multipart upload of %s: %v", key, err)
	}
	return firstErr
}
