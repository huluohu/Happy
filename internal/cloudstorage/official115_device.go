package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

const (
	official115DeviceCode   = "https://passportapi.115.com/open/authDeviceCode"
	official115DeviceStatus = "https://qrcodeapi.115.com/get/status/"
	official115DeviceToken  = "https://passportapi.115.com/open/deviceCodeToToken"
	official115DeviceAge    = 3 * time.Minute
	official115PollGap      = 2 * time.Second
)

type official115DeviceContract struct {
	id   string
	http *http.Client
}

type official115DevicePending struct {
	handle, uid, sign, verifier string
	stamp                       int64
}

func (*official115DevicePending) String() string     { return "[115 device authorization redacted]" }
func (p *official115DevicePending) GoString() string { return p.String() }

func NewOfficial115Device(id, folder, origin string, tr ...http.RoundTripper) (*BrowserConnection, error) {
	if !providerID.MatchString(id) {
		return nil, ErrInvalid
	}
	c, h, err := newOfficial115Read(folder, origin, tr)
	if err != nil {
		return nil, err
	}
	c.official115Device = &official115DeviceContract{id: id, http: h}
	return c, nil
}

func (d *official115DeviceContract) req(ctx context.Context, endpoint string, query, form url.Values) (*http.Response, error) {
	method, body := http.MethodGet, ""
	if form != nil {
		method, body = http.MethodPost, form.Encode()
	}
	if query != nil {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Accept-Encoding", "identity")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return d.http.Do(req)
}

func (d *official115DeviceContract) begin(ctx context.Context) (*official115DevicePending, string, error) {
	var random [64]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, "", ErrProvider
	}
	handle := base64.RawURLEncoding.EncodeToString(random[:32])
	verifier := base64.RawURLEncoding.EncodeToString(random[32:])
	clear(random[:])
	challenge := sha256.Sum256([]byte(verifier))
	resp, err := d.req(ctx, official115DeviceCode, nil, url.Values{
		"client_id": {d.id}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"sha256"},
	})
	if err != nil {
		return nil, "", ErrProvider
	}
	var out struct {
		State *int `json:"state"`
		Code  *int `json:"code"`
		Data  struct {
			UID   string `json:"uid"`
			Sign  string `json:"sign"`
			Stamp *int64 `json:"time"`
			QR    string `json:"qrcode"`
		} `json:"data"`
	}
	if readJSON(resp, &out) != nil || out.State == nil || *out.State != 1 || out.Code == nil || *out.Code != 0 ||
		len(out.Data.UID) > 256 || !bearer.MatchString(out.Data.UID) || len(out.Data.Sign) > 512 || !safeName(out.Data.Sign) ||
		out.Data.Stamp == nil || *out.Data.Stamp < 0 || len(out.Data.QR) > 512 || !safeName(out.Data.QR) || ctx.Err() != nil {
		return nil, "", ErrProvider
	}
	// Encode the provider's text locally. It is never treated as a URL to visit.
	png, err := qrcode.Encode(out.Data.QR, qrcode.Medium, 320)
	if err != nil {
		return nil, "", ErrProvider
	}
	return &official115DevicePending{handle, out.Data.UID, out.Data.Sign, verifier, *out.Data.Stamp}, base64.StdEncoding.EncodeToString(png), nil
}

func (d *official115DeviceContract) poll(ctx context.Context, p *official115DevicePending) (string, error) {
	resp, err := d.req(ctx, official115DeviceStatus, url.Values{
		"uid": {p.uid}, "time": {strconv.FormatInt(p.stamp, 10)}, "sign": {p.sign},
	}, nil)
	if err != nil {
		var timeout net.Error
		if ctx.Err() == nil && errors.As(err, &timeout) && timeout.Timeout() {
			return "wait", nil
		}
		return "", ErrProvider
	}
	var out struct {
		State *int `json:"state"`
		Code  *int `json:"code"`
		Data  *struct {
			Status *int `json:"status"`
		} `json:"data"`
	}
	if readJSON(resp, &out) != nil || out.State == nil || ctx.Err() != nil {
		return "", ErrProvider
	}
	if *out.State == 0 {
		return "expired", nil
	}
	if *out.State != 1 || out.Code == nil || *out.Code != 0 {
		return "", ErrProvider
	}
	if out.Data == nil || out.Data.Status == nil {
		return "wait", nil
	}
	switch *out.Data.Status {
	case 1:
		return "scanned", nil
	case 2:
		return "approved", nil
	default:
		return "", ErrProvider
	}
}

func (c *BrowserConnection) expireDeviceLease(l *browserLease, ttl context.Context) {
	context.AfterFunc(ttl, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lease == l && l.ctx == ttl {
			c.clear()
		}
	})
}

// RetireIdleOfficial115Device and BeginOfficial115Device serialize admission.
// A setup replacement cannot overlap a challenge, an active grant or an
// earlier view beginning a scan on this now-retired connection.
func (c *BrowserConnection) RetireIdleOfficial115Device() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	if c.official115Device == nil || c.lease != nil {
		return false
	}
	c.official115DeviceRetired = true
	return true
}

func (c *BrowserConnection) BeginOfficial115Device(ctx context.Context, owner string) (BrowserStart, error) {
	if c.official115Device == nil || !safeName(owner) || ctx.Err() != nil {
		return BrowserStart{}, ErrScope
	}
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	if c.official115DeviceRetired || c.lease != nil {
		c.mu.Unlock()
		return BrowserStart{}, ErrScope
	}
	lease, cancel := context.WithTimeout(context.Background(), official115DeviceAge)
	l := &browserLease{owner: owner, expires: now.Add(official115DeviceAge), ctx: lease, cancel: cancel}
	c.lease = l
	c.expireDeviceLease(l, lease)
	c.mu.Unlock()

	request, stop := browserOperation(ctx, lease)
	defer stop()
	p, qr, err := c.official115Device.begin(request)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || c.lease != l || request.Err() != nil || !c.clock().Before(l.expires) {
		if c.lease == l {
			c.clear()
		}
		if err != nil {
			return BrowserStart{}, err
		}
		return BrowserStart{}, ErrScope
	}
	l.official115Pending = p
	return BrowserStart{Handle: p.handle, QRPNG: qr, Folder: c.folder}, nil
}

func (c *BrowserConnection) PollOfficial115Device(ctx context.Context, owner, handle string) (string, error) {
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if c.official115Device == nil || !l.owned(owner) || l.official115Pending == nil || l.official115Pending.uid == "" ||
		len(handle) != 43 || subtle.ConstantTimeCompare([]byte(l.official115Pending.handle), []byte(handle)) != 1 {
		c.mu.Unlock()
		return "", ErrScope
	}
	if l.official115Polling || now.Before(l.official115Next) {
		state := "wait"
		if l.official115Scanned {
			state = "scanned"
		}
		c.mu.Unlock()
		return state, nil
	}
	p, lease := l.official115Pending, l.ctx
	l.official115Polling = true
	l.official115Next = now.Add(official115PollGap)
	c.mu.Unlock()
	request, stop := browserOperation(ctx, lease)
	defer stop()
	state, err := c.official115Device.poll(request, p)

	c.mu.Lock()
	if c.lease != l {
		c.mu.Unlock()
		return "", ErrScope
	}
	if err != nil || request.Err() != nil || !c.clock().Before(l.expires) || state == "expired" {
		c.clear()
		c.mu.Unlock()
		if err != nil {
			return "", err
		}
		if state == "expired" {
			return state, nil
		}
		return "", ErrScope
	}
	if state != "approved" {
		l.official115Polling = false
		l.official115Scanned = l.official115Scanned || state == "scanned"
		if l.official115Scanned {
			state = "scanned"
		}
		c.mu.Unlock()
		return state, nil
	}
	// Burn the local device attempt before the one allowed token exchange.
	// No concurrent poll or uncertain response can cause another exchange.
	// Retain just the cancellation selector until the exchange resolves.
	l.official115Pending = &official115DevicePending{handle: p.handle}
	c.mu.Unlock()

	resp, err := c.official115Device.req(request, official115DeviceToken, nil, url.Values{
		"uid": {p.uid}, "code_verifier": {p.verifier},
	})
	var grant ephemeralGoogleGrant
	var reader BinaryReader
	if err == nil {
		grant, err = official115ReadGrant(request, resp, c.clock())
		if err == nil {
			reader, err = c.reader(grant.token)
		}
		if err == nil {
			_, err = reader.List(request)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l {
		return "", ErrScope
	}
	remaining := grant.expires.Sub(c.clock())
	if err != nil || remaining <= 0 || request.Err() != nil || !c.clock().Before(l.expires) {
		c.clear()
		return "", ErrProvider
	}
	// Stop the pending deadline without inheriting it into the read lease.
	oldCancel := l.cancel
	l.ctx, l.cancel = context.WithTimeout(context.Background(), remaining)
	l.official115Pending = nil
	l.reader, l.expires = reader, grant.expires
	l.official115ReadRevision = newOfficial115ReadRevision()
	c.expireDeviceLease(l, l.ctx)
	oldCancel()
	return "connected", nil
}

// DisconnectOfficial115Reviewed clears only the exact read grant or waiting
// QR challenge reviewed on this page. A completed scan is a new authority.
func (c *BrowserConnection) DisconnectOfficial115Reviewed(owner, revision, handle string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lease
	if c.provider != Official115Provider || owner == "" || !l.owned(owner) || l.ctx.Err() != nil || !c.clock().Before(l.expires) {
		return false
	}
	if l.reader != nil {
		if handle != "" || len(revision) != 64 || subtle.ConstantTimeCompare([]byte(l.official115ReadRevision), []byte(revision)) != 1 {
			return false
		}
	} else if c.official115Device == nil || revision != "" || len(handle) != 43 || l.official115Pending == nil ||
		subtle.ConstantTimeCompare([]byte(l.official115Pending.handle), []byte(handle)) != 1 {
		return false
	}
	c.clear()
	return true
}
