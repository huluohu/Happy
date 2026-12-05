package cloudstorage

import (
	"context"
	"crypto/subtle"
	"net/http"
	"time"
)

// NewAlipanQRBrowserReference wires the public QR-shaped exchange to the
// fixed-folder importer in an owned fixture. It is not a runtime app profile.
func NewAlipanQRBrowserReference(api, media, callback, qr, client, drive, folder string, tr http.RoundTripper) (*BrowserConnection, error) {
	c, err := NewAlipanBrowserReference(api, media, callback, drive, folder, tr)
	if err != nil {
		return nil, err
	}
	q, err := newAlipanQRContract(api, qr, client, tr, c.clock)
	if err != nil {
		return nil, err
	}
	c.alipanQR = q
	c.open, c.exchange = nil, nil
	return c, nil
}

func (c *BrowserConnection) BeginAlipanQR(ctx context.Context, owner string) (BrowserStart, error) {
	if c.alipanQR == nil || (c.alipanWrite != nil && !c.alipanWriteCurrent()) || !safeName(owner) || ctx.Err() != nil {
		return BrowserStart{}, ErrScope
	}
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	if c.lease != nil {
		c.mu.Unlock()
		return BrowserStart{}, ErrScope
	}
	lease, cancel := context.WithCancel(context.Background())
	l := &browserLease{owner: owner, expires: now.Add(3 * time.Minute), ctx: lease, cancel: cancel}
	c.lease = l
	c.mu.Unlock()

	request, stop := browserOperation(ctx, l.ctx)
	defer stop()
	p, err := c.alipanQR.begin(request, owner)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || c.lease != l || request.Err() != nil || !c.clock().Before(l.expires) {
		if p != nil {
			p.erase()
		}
		if c.lease == l {
			c.clear()
		}
		if err != nil {
			return BrowserStart{}, err
		}
		return BrowserStart{}, ErrScope
	}
	l.alipanPending = p
	return BrowserStart{URL: p.link, Folder: c.folder, Handle: p.key}, nil
}

func (c *BrowserConnection) PollAlipanQR(ctx context.Context, owner, handle string) (string, error) {
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if c.alipanQR == nil || (c.alipanWrite != nil && !c.alipanWriteCurrent()) || !l.owned(owner) || l.alipanPending == nil ||
		len(handle) != 43 || subtle.ConstantTimeCompare([]byte(l.alipanPending.key), []byte(handle)) != 1 {
		c.mu.Unlock()
		return "", ErrScope
	}
	if l.alipanPolling {
		c.mu.Unlock()
		return "wait", nil
	}
	p := l.alipanPending
	l.alipanPolling = true
	c.mu.Unlock()

	request, stop := browserOperation(ctx, l.ctx)
	defer stop()
	status, err := c.alipanQR.poll(request, p, owner, handle)
	var reader *alipanReadContract
	if err == nil && status.State == "LoginSuccess" {
		value, e := c.reader(status.Grant.token)
		var ok bool
		reader, ok = value.(*alipanReadContract)
		if e != nil || !ok {
			err = ErrScope
		} else {
			id, e := reader.grantIdentity(request)
			if e != nil || (c.alipanQR.expectedUser != "" && id != c.alipanQR.expectedUser) {
				err = ErrScope
			} else {
				reader.owner = id
			}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	l.alipanPolling = false
	if c.lease != l {
		return "", ErrScope
	}
	if err != nil || request.Err() != nil || !c.clock().Before(l.expires) || status.State == "QRCodeExpired" {
		c.clear()
		if err != nil {
			return "", err
		}
		if status.State == "QRCodeExpired" {
			return status.State, nil
		}
		return "", ErrScope
	}
	if status.State == "LoginSuccess" {
		remaining := status.Grant.expires.Sub(c.clock())
		if remaining <= 0 {
			c.clear()
			return "", ErrScope
		}
		// End active requests even if no subsequent browser poll calls
		// prune. Manual transfers use the grant context as well as the
		// already-bounded scheduler, and cancellation is scoped to this lease.
		grant, cancelGrant := context.WithTimeout(l.ctx, remaining)
		cancelPending := l.cancel
		l.ctx, l.cancel = grant, func() {
			cancelGrant()
			cancelPending()
		}
		l.alipanPending = nil
		l.reader, l.expires = reader, status.Grant.expires
	}
	return status.State, nil
}

// NewAlipanOwnedReadProfile binds the original synthetic account. Neither
// a different account with the same drive nor additional scopes are eligible.
func NewAlipanOwnedReadProfile(api, media, origin, qr, client, account, drive, folder string, tr http.RoundTripper) (*BrowserConnection, error) {
	if !providerID.MatchString(account) {
		return nil, ErrInvalid
	}
	c, err := NewAlipanQRBrowserReference(api, media, origin+alipanReferenceCallback, qr, client, drive, folder, tr)
	if err != nil {
		return nil, err
	}
	c.alipanQR.expectedUser = account
	return c, nil
}
