package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"time"
)

const AlipanOwnedUploadLimit = maxBinary

type alipanUploadReview struct {
	nonce     string
	selection string
	intent    alipanUploadIntent
	expires   time.Time
}

type alipanOwnedWriteConfig struct {
	drive, folder, upload, fingerprint string
	journal                            alipanOwnedJournal
}

// NewAlipanOwnedQRWriteReference is limited to an explicit owned loopback
// profile with independent file/part origins; it never reaches live Alipan.
func NewAlipanOwnedQRWriteReference(api, media, callback, qr, upload, client, drive, folder, journalDir, journalIdentity, fingerprint string, tr http.RoundTripper) (*BrowserConnection, error) {
	c, err := NewAlipanQRBrowserReference(api, media, callback, qr, client, drive, folder, tr)
	if err != nil {
		return nil, err
	}
	baseReader := c.reader
	c.reader = func(token string) (BinaryReader, error) {
		r, err := baseReader(token)
		if err != nil {
			return nil, err
		}
		r.(*alipanReadContract).ownedWrite = true
		return r, nil
	}
	r, err := c.reader("fixture")
	if err != nil {
		return nil, err
	}
	p, err := newAlipanOwnedHTTP(r.(*alipanReadContract), upload, func() bool { return false })
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(p.upload)
	for _, addr := range []string{api, media, qr, callback} {
		a, _ := url.Parse(addr)
		if u.Port() == a.Port() {
			return nil, ErrScope
		}
	}
	journal, err := openAlipanOwnedJournal(journalDir, journalIdentity, client, fingerprint)
	if err != nil {
		return nil, err
	}
	c.alipanQR.ownedWrite = true
	c.alipanWrite = &alipanOwnedWriteConfig{drive, folder, p.upload, fingerprint, journal}
	return c, nil
}

// NewAlipanOwnedNativeWriteProfile additionally pins the test account before
// minting a lease. Only the native profile loader should call it.
func NewAlipanOwnedNativeWriteProfile(api, media, origin, qr, upload, client, account, drive, folder, journalDir, journalIdentity, fingerprint string, tr http.RoundTripper) (*BrowserConnection, error) {
	if !providerID.MatchString(account) {
		return nil, ErrInvalid
	}
	c, e := NewAlipanOwnedQRWriteReference(api, media, origin+alipanReferenceCallback, qr, upload, client, drive, folder, journalDir, journalIdentity, fingerprint, tr)
	if e != nil {
		return nil, e
	}
	c.alipanQR.expectedUser = account
	return c, nil
}

func (c *BrowserConnection) alipanWriteCurrent() bool {
	return c.alipanWrite != nil && c.alipanWrite.journal.current()
}

func (c *BrowserConnection) PrepareAlipanUpload(ctx context.Context, owner, name, digest string, size int) (string, error) {
	nonce, _, err := c.PrepareAlipanSelectedUpload(ctx, owner, "", name, digest, size)
	return nonce, err
}

// PrepareAlipanSelectedUpload reviews exactly one owned fixture folder, never
// a path or provider identifier submitted by the browser.
func (c *BrowserConnection) PrepareAlipanSelectedUpload(ctx context.Context, owner, selection, name, digest string, size int) (nonce, folder string, err error) {
	w := c.alipanWrite
	if !c.alipanWriteCurrent() || ctx.Err() != nil {
		return "", "", ErrScope
	}
	err = c.alipanView(ctx, owner, selection, func(call context.Context, l *browserLease, r *alipanReadContract, target alipanFolderTarget) error {
		if target.file.ID != "" || (selection != "" && !target.folderSelection) || !r.ownedWrite {
			return ErrScope
		}
		a := alipanUploadIntent{r.drive, r.folder, name, size, digest}
		if !a.valid() {
			return ErrInvalid
		}
		if selection != "" && r.checkGrant(call) != nil {
			return ErrScope
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return ErrProvider
		}
		nonce = base64.RawURLEncoding.EncodeToString(random[:])
		folder = w.folder
		for _, f := range target.chain {
			folder += " / " + f.Name
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !w.journal.current() || c.lease != l || call.Err() != nil || !c.clock().Before(l.expires) {
			return ErrScope
		}
		l.alipanReview = &alipanUploadReview{nonce: nonce, selection: selection, intent: a, expires: c.clock().Add(2 * time.Minute)}
		return nil
	})
	return
}

func (c *BrowserConnection) CommitAlipanUpload(ctx context.Context, owner, nonce string, data []byte, active func() bool) (out AlipanUploadReceipt, err error) {
	w := c.alipanWrite
	if !c.alipanWriteCurrent() || len(nonce) != 43 || active == nil || !active() {
		return out, ErrScope
	}
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(owner) || l.alipanReview == nil || !c.clock().Before(l.alipanReview.expires) ||
		subtle.ConstantTimeCompare([]byte(nonce), []byte(l.alipanReview.nonce)) != 1 {
		c.mu.Unlock()
		return out, ErrScope
	}
	review := l.alipanReview
	l.alipanReview = nil
	c.mu.Unlock()
	out = AlipanUploadReceipt{State: "not-started", Name: review.intent.Name}
	live := func() bool {
		c.mu.Lock()
		ok := c.lease == l && c.clock().Before(l.expires)
		c.mu.Unlock()
		return ok && active() && w.journal.current()
	}
	err = c.alipanView(ctx, owner, review.selection, func(call context.Context, lease *browserLease, reader *alipanReadContract, target alipanFolderTarget) error {
		if lease != l || target.file.ID != "" || (review.selection != "" && !target.folderSelection) || reader.folder != review.intent.Parent || reader.drive != review.intent.Drive || !live() {
			return ErrScope
		}
		p, e := newAlipanOwnedHTTP(reader, w.upload, live)
		if e != nil {
			return e
		}
		cat, e := reader.List(call)
		if e != nil {
			if review.selection != "" && call.Err() == nil && live() {
				return nil // No write was dispatched.
			}
			return e
		}
		var captured alipanUploadBinding
		out = runAlipanOwnedCreate(call, review.intent, cat.Entries, data, func(a alipanUploadIntent) error {
			if !live() || call.Err() != nil {
				return ErrScope
			}
			return w.journal.reserve(a)
		}, p, func(a alipanUploadIntent, b alipanUploadBinding) error {
			if !live() || call.Err() != nil {
				return ErrScope
			}
			if err := w.journal.bind(a, reader.owner, b); err != nil {
				return err
			}
			captured = b
			return nil
		})
		if out.State == "verified" || out.conflict != "" {
			if !live() || call.Err() != nil || settleAlipanUpload(w.journal, out, review.intent, reader.owner, captured) != nil {
				out = AlipanUploadReceipt{State: "unknown", Name: review.intent.Name}
			}
		}
		return nil
	})
	return
}
