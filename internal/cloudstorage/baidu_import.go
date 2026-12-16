package cloudstorage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"
)

// WithBaiduImportSource supplies a single verified direct child while the
// current read grant and request remain active. The caller decides whether a
// separate local transaction actually committed; Baidu receives no writes.
func (c *BrowserConnection) WithBaiduImportSource(ctx context.Context, session string, selected Entry, use func(context.Context, Download) error) error {
	if c.provider != "baidu" || !validBaiduCatalogVersion(selected.Version) {
		return ErrInvalid
	}
	return c.withRegionalImportSource(ctx, session, selected, use)
}

// WithAlipanReferenceImportSource is reachable only from the isolated Alipan
// reference connector. A complete catalog and exact version remain required.
func (c *BrowserConnection) WithAlipanReferenceImportSource(ctx context.Context, session string, selected Entry, use func(context.Context, Download) error) error {
	if c.provider != alipanReferenceProvider || c.referenceOrigin == "" || selected.Version == "" {
		return ErrInvalid
	}
	if isAlipanViewHandle(selected.ID) {
		return c.withAlipanFolderFile(ctx, session, selected.ID, &selected, use)
	}
	return c.withRegionalImportSource(ctx, session, selected, use)
}

func (c *BrowserConnection) withRegionalImportSource(ctx context.Context, session string, selected Entry, use func(context.Context, Download) error) error {
	return c.withPinnedRegionalImportSource(ctx, session, selected, nil, use)
}
func (c *BrowserConnection) withPinnedRegionalImportSource(ctx context.Context, session string, selected Entry, pin *ReviewedBaiduImport, use func(context.Context, Download) error) error {
	if use == nil || selected.Kind != KindBinary ||
		!safeName(selected.ID) || !safeName(selected.Name) || selected.Bytes < 0 || selected.Bytes > maxBinary {
		return ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	// Bound any pending provider or local operation, and never extend the lease.
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(session) || l.reader == nil || (pin != nil && (pin.c != c || !pin.currentLocked())) {
		c.mu.Unlock()
		return ErrScope
	}
	reader := l.reader
	remaining := l.expires.Sub(c.clock())
	c.mu.Unlock()
	retireBaiduGrant := func(err error) error {
		if c.provider == "baidu" && errors.Is(err, ErrBaiduGrant) {
			// An old response cannot cancel a freshly authorized replacement.
			c.mu.Lock()
			if c.lease == l {
				c.clear()
			}
			c.mu.Unlock()
		}
		return err
	}
	if remaining > 60*time.Second {
		remaining = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	ctx, done := browserOperation(ctx, l.ctx)
	defer done()
	if ctx.Err() != nil {
		return ErrScope
	}
	verifySelected := func() error {
		cat, e := reader.List(ctx)
		if c.provider == "baidu" && errors.Is(e, ErrBaiduGrant) {
			return retireBaiduGrant(e)
		}
		if e != nil || cat.Coverage != AuthorizedSubset {
			return ErrIncomplete
		}
		found := false
		for _, f := range cat.Entries {
			if f.ID != selected.ID {
				continue
			}
			if found || f != selected {
				return ErrScope
			}
			found = true
		}
		if !found {
			return ErrScope
		}
		return nil
	}
	if e := verifySelected(); e != nil {
		return e
	}
	file, e := downloadCatalogSelection(ctx, reader, selected)
	if e != nil {
		return retireBaiduGrant(e)
	}
	defer clear(file.Data)
	sum := sha256.Sum256(file.Data)
	if file.Entry != selected || int64(len(file.Data)) != selected.Bytes ||
		hex.EncodeToString(sum[:]) != file.SHA256 || ctx.Err() != nil {
		return ErrIncomplete
	}
	// Baidu's metadata describes the object, not its current membership
	// in the approved folder. Recheck the selected row before local custody.
	if c.provider == "baidu" {
		if e := verifySelected(); e != nil {
			return e
		}
		if ctx.Err() != nil {
			return ErrScope
		}
	}
	return use(ctx, file)
}

// BaiduImportReview identifies a selection, not a credential. Only the
// original owner and live reader on the server can authorize the read.
type BaiduImportReview struct {
	Folder   string `json:"folder"`
	Revision string `json:"revision"`
	Grant    string `json:"grant"`
}

type ReviewedBaiduImport struct {
	c      *BrowserConnection
	lease  *browserLease
	owner  string
	review BaiduImportReview
}

func (r *ReviewedBaiduImport) currentLocked() bool {
	c, l := r.c, r.lease
	if c.provider != "baidu" || l == nil || c.lease != l || r.owner == "" || !l.owned(r.owner) || l.reader == nil || l.ctx.Err() != nil ||
		!c.clock().Before(l.expires) || r.review.Folder == "" || r.review.Folder != c.folder || (l.folder != "" && l.folder != r.review.Folder) ||
		len(r.review.Revision) != 64 || subtle.ConstantTimeCompare([]byte(l.baiduDisconnectRevision), []byte(r.review.Revision)) != 1 {
		return false
	}
	if c.openDirectory == nil {
		return r.review.Grant == "" && l.baiduDirectoryGrant == ""
	}
	return len(r.review.Grant) == 43 && subtle.ConstantTimeCompare([]byte(l.baiduDirectoryGrant), []byte(r.review.Grant)) == 1
}

func (c *BrowserConnection) BindBaiduImport(owner string, review BaiduImportReview) (*ReviewedBaiduImport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	r := &ReviewedBaiduImport{c, c.lease, owner, review}
	if !r.currentLocked() {
		return nil, ErrScope
	}
	return r, nil
}

// BaiduImportPublish admits at most one bounded local upload. Never call
// provider or session methods inside its commit callback.
type BaiduImportPublish func(commit func() error) error

func (r *ReviewedBaiduImport) Read(ctx context.Context, selected Entry, use func(context.Context, Download, BaiduImportPublish) error) error {
	if r == nil || r.c == nil || use == nil || !validBaiduCatalogVersion(selected.Version) {
		return ErrInvalid
	}
	return r.c.withPinnedRegionalImportSource(ctx, r.owner, selected, r, func(call context.Context, file Download) error {
		active := true
		defer func() { r.c.mu.Lock(); active = false; r.c.mu.Unlock() }()
		return use(call, file, func(commit func() error) error {
			r.c.mu.Lock()
			defer r.c.mu.Unlock()
			if !active || commit == nil || call.Err() != nil || !r.currentLocked() {
				return ErrScope
			}
			active = false
			return commit()
		})
	})
}
