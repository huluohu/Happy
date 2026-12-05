package webdavservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"

	"golang.org/x/net/webdav"
)

// validatorBudget belongs to one request/one exclusively pinned transaction.
// No content cache crosses requests or relies on timestamp/length identity.
// Reservations cap actual bytes even if a future handler hashes in parallel.
type validatorBudget struct {
	mu        sync.Mutex
	remaining int64
	fileMax   int64
}

func (b *validatorBudget) reserve(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if int64(n) > b.remaining {
		n = int(b.remaining)
	}
	b.remaining -= int64(n)
	return n
}
func (b *validatorBudget) refund(n int) {
	b.mu.Lock()
	b.remaining += int64(n)
	b.mu.Unlock()
}

type validatorInfo struct {
	os.FileInfo
	fs   *checkedFS
	name string
}

func (f *checkedFS) validatorInfo(name string, info os.FileInfo) os.FileInfo {
	if info.Mode().IsRegular() {
		return &validatorInfo{info, f, name}
	}
	return info
}
func resourceETag(c context.Context, info os.FileInfo) (string, error) {
	v, ok := info.(webdav.ETager)
	if !ok || !info.Mode().IsRegular() {
		return "", ErrUnavailable
	}
	return v.ETag(c)
}
func (v *validatorInfo) ETag(c context.Context) (string, error) {
	check := func() error {
		if err := c.Err(); err != nil {
			return err
		}
		return v.fs.check()
	}
	if err := check(); err != nil {
		return "", err
	}
	budget := v.fs.validator
	size := v.Size()
	if budget == nil || size < 0 || size > budget.fileMax || size > 1<<30 {
		return "", ErrCapacity
	}
	// A separate checked read-only descriptor keeps GET/PUT handles and their
	// offsets untouched. It is opened only through this transaction's owned FS.
	file, err := v.fs.OpenFile(c, v.name, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	var buffer [32 << 10]byte
	for remaining := size; remaining > 0; {
		if err = check(); err != nil {
			return "", err
		}
		count := len(buffer)
		if int64(count) > remaining {
			count = int(remaining)
		}
		count = budget.reserve(count)
		if count == 0 {
			return "", ErrCapacity
		}
		n, readErr := file.Read(buffer[:count])
		budget.refund(count - n)
		if n > 0 {
			h.Write(buffer[:n])
			remaining -= int64(n)
		}
		if readErr != nil && readErr != io.EOF {
			return "", readErr
		}
		if n == 0 || (readErr == io.EOF && remaining > 0) {
			return "", io.ErrUnexpectedEOF
		}
	}
	if err = check(); err != nil {
		return "", err
	}
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !after.Mode().IsRegular() || after.Size() != size || !after.ModTime().Equal(v.ModTime()) {
		return "", ErrUnavailable
	}
	return `"sha256-` + hex.EncodeToString(h.Sum(nil)) + `"`, nil
}
