package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"time"

	qrcode "github.com/skip2/go-qrcode"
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
	if c.lease != nil || c.officialAlipanQRRetired {
		c.mu.Unlock()
		return BrowserStart{}, ErrScope
	}
	var lease context.Context
	var cancel context.CancelFunc
	if c.alipanQR.official {
		lease, cancel = context.WithTimeout(context.Background(), 3*time.Minute)
	} else {
		lease, cancel = context.WithCancel(context.Background())
	}
	l := &browserLease{owner: owner, expires: now.Add(3 * time.Minute), ctx: lease, cancel: cancel}
	c.lease = l
	if c.alipanQR.official {
		c.expireDeviceLease(l, lease)
	}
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
	if c.alipanQR.official {
		image, err := qrcode.Encode(p.link, qrcode.Medium, 320)
		if err != nil {
			c.clear()
			return BrowserStart{}, ErrProvider
		}
		return BrowserStart{Folder: c.folder, Handle: p.key, QRPNG: base64.StdEncoding.EncodeToString(image)}, nil
	}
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
		} else if c.alipanQR.official {
			err = reader.checkGrant(request)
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
		if c.alipanQR.official {
			var revision [32]byte
			if _, err := rand.Read(revision[:]); err != nil {
				c.clear()
				return "", ErrProvider
			}
			retireQR := l.cancel
			l.ctx, l.cancel = context.WithTimeout(context.Background(), remaining)
			l.alipanPending = nil
			l.reader, l.expires = reader, status.Grant.expires
			l.officialAlipanReadRevision = hex.EncodeToString(revision[:])
			c.expireDeviceLease(l, l.ctx)
			retireQR()
			return status.State, nil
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

// RetireIdleOfficialAlipanQR prevents a detached page from starting a new
// challenge on an old profile after the owner replaces the settings.
func (c *BrowserConnection) RetireIdleOfficialAlipanQR() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	if c.alipanQR == nil || !c.alipanQR.official || c.lease != nil {
		return false
	}
	c.officialAlipanQRRetired = true
	return true
}

// CancelOfficialAlipanQR cancels only the reviewed pending QR, not a newer
// challenge or the read grant that a successful scan has established.
func (c *BrowserConnection) CancelOfficialAlipanQR(owner, handle string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	l := c.lease
	if c.alipanQR == nil || !c.alipanQR.official || !l.owned(owner) || l.reader != nil || l.alipanPending == nil ||
		len(handle) != 43 || subtle.ConstantTimeCompare([]byte(handle), []byte(l.alipanPending.key)) != 1 {
		return false
	}
	c.clear()
	return true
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
