package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

const GoogleUploadLimit = maxBinary

var errGoogleCreateReserved = errors.New("google drive upload was already reserved or the journal is unavailable")

type googleCreateJournal interface {
	reserveGoogle(string, googleCreateAttempt) error
	findGoogle(string, string, string) (googleCreateAttempt, error)
}
type googleBrowserCreate struct {
	app     string
	journal googleCreateJournal
}
type googleCreateReview struct {
	key, name, digest string
	size              int
	expires           time.Time
}
type GoogleUploadReceipt struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

func NewGooglePickerUploadBrowser(id, secret, callback, folder, project, key, journal string, tr ...http.RoundTripper) (*BrowserConnection, error) {
	return newGooglePickerUploadBrowser(id, secret, callback, folder, project, key, func() (googleCreateJournal, error) {
		return openGoogleCreateJournal(journal)
	}, tr...)
}

func NewGoogleContainerUploadBrowser(id, secret, callback, folder, project, key, journal, binding string, tr ...http.RoundTripper) (*BrowserConnection, error) {
	return newGooglePickerUploadBrowser(id, secret, callback, folder, project, key, func() (googleCreateJournal, error) {
		return openGoogleContainerJournal(journal, binding, id, folder)
	}, tr...)
}

func newGooglePickerUploadBrowser(id, secret, callback, folder, project, key string, openJournal func() (googleCreateJournal, error), tr ...http.RoundTripper) (*BrowserConnection, error) {
	if !providerID.MatchString(folder) || folder == "root" {
		return nil, ErrInvalid
	}
	c, err := NewGooglePickerBrowser(id, secret, callback, folder, project, key, tr...)
	if err != nil {
		return nil, err
	}
	f, err := openJournal()
	if err != nil {
		return nil, err
	}
	c.googleCreate = &googleBrowserCreate{id, f}
	return c, nil
}
func googleUploadInput(name, digest string, size int) bool {
	return validGoogleCreateName(name) && validLowerSHA256(digest) && size > 0 && size <= GoogleUploadLimit
}
func (c *BrowserConnection) PrepareGoogleUpload(owner, name, digest string, size int) (string, error) {
	if c.googleCreate == nil || !googleUploadInput(name, digest, size) {
		return "", ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.reader == nil || l.folder != c.folder {
		return "", ErrScope
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", ErrProvider
	}
	id := base64.RawURLEncoding.EncodeToString(token[:])
	l.googleCreateReview = &googleCreateReview{id, name, digest, size, now.Add(2 * time.Minute)}
	return id, nil
}

func (c *BrowserConnection) CommitGoogleUpload(ctx context.Context, owner, key string, data []byte, authorize func(context.Context) error) (GoogleUploadReceipt, error) {
	if c.googleCreate == nil || authorize == nil || len(data) < 1 || len(data) > GoogleUploadLimit || !c.archiveBusy.CompareAndSwap(false, true) {
		return GoogleUploadReceipt{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.reader == nil || l.folder != c.folder || l.googleCreateReview == nil {
		c.mu.Unlock()
		return GoogleUploadReceipt{}, ErrScope
	}
	draft := *l.googleCreateReview
	l.googleCreateReview = nil
	c.mu.Unlock()
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(key), []byte(draft.key)) != 1 || !now.Before(draft.expires) || draft.size != len(data) || draft.digest != hex.EncodeToString(sum[:]) {
		return GoogleUploadReceipt{}, ErrScope
	}
	result := GoogleUploadReceipt{Status: "unknown"}
	work, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	err := c.run(work, owner, func(ctx context.Context, r BinaryReader) error {
		reader, ok := r.(*GooglePickerCatalog)
		if !ok || reader.folder != c.folder || authorize(ctx) != nil {
			return ErrScope
		}
		check := func(ctx context.Context) error {
			if ctx.Err() != nil || authorize(ctx) != nil {
				return ErrScope
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.lease != l || c.lease.reader != reader || !c.clock().Before(l.expires) || !c.clock().Before(draft.expires) {
				return ErrScope
			}
			return nil
		}
		if check(ctx) != nil {
			return ErrScope
		}
		if prior, err := c.googleCreate.journal.findGoogle(c.googleCreate.app, c.folder, draft.name); err == nil && prior.ID != "" {
			result.Status = "reserved"
			return nil
		}
		catalog, err := reader.List(ctx)
		if err != nil || catalog.Coverage != AuthorizedSubset {
			return ErrIncomplete
		}
		for _, item := range catalog.Entries {
			if baiduCompareKey(item.Name) == baiduCompareKey(draft.name) {
				result.Status = "conflict"
				return nil
			}
		}
		a, err := reader.googlePrepareCreate(ctx, draft.name, data)
		if err != nil {
			return err
		}
		if check(ctx) != nil {
			return ErrScope
		}
		if err := c.googleCreate.journal.reserveGoogle(c.googleCreate.app, a); err != nil {
			result.Status = "reserved"
			return nil
		}
		finalCheck := func(ctx context.Context) error {
			if pinned, ok := c.googleCreate.journal.(interface{ intact(string, string) bool }); ok && !pinned.intact(c.googleCreate.app, a.Parent) {
				return ErrScope
			}
			return check(ctx)
		}
		if err := reader.googleSendCreate(ctx, a, data, finalCheck); err != nil && !errors.Is(err, errGoogleCreateUnknown) {
			return nil
		}
		if check(ctx) != nil {
			return nil
		}
		entry, err := reader.googleReadCreateReceipt(ctx, a)
		if err == nil && check(ctx) == nil {
			result = GoogleUploadReceipt{"stored", entry.ID, entry.Name, a.SHA256}
		}
		return nil
	})
	if err != nil {
		return GoogleUploadReceipt{}, err
	}
	return result, nil
}
func (c *BrowserConnection) CheckGoogleUpload(ctx context.Context, owner, name, digest string, size int) (GoogleUploadReceipt, error) {
	if c.googleCreate == nil || !googleUploadInput(name, digest, size) || !c.archiveBusy.CompareAndSwap(false, true) {
		return GoogleUploadReceipt{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	out := GoogleUploadReceipt{Status: "unknown"}
	e := c.run(ctx, owner, func(ctx context.Context, r BinaryReader) error {
		reader, ok := r.(*GooglePickerCatalog)
		if !ok || reader.folder != c.folder {
			return ErrScope
		}
		a, err := c.googleCreate.journal.findGoogle(c.googleCreate.app, c.folder, name)
		if err != nil || a.Name != name || a.SHA256 != digest || a.Bytes != size {
			return nil
		}
		entry, err := reader.googleReadCreateReceipt(ctx, a)
		if err == nil {
			out = GoogleUploadReceipt{"stored", entry.ID, entry.Name, a.SHA256}
		}
		return nil
	})
	if e != nil {
		return GoogleUploadReceipt{}, e
	}
	return out, nil
}
