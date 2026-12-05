package cloudstorage

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const alipanReferenceProvider = "alipan-reference"
const alipanReferenceCallback = "/api/cloud-storage/alipan-reference/oauth/callback"

// NewAlipanBrowserReference is deliberately a loopback-only contract witness.
// The exchange below is not the vendor's OAuth API. No production runtime
// configures it or discovers approved hosts, scopes, or credentials this way.
func NewAlipanBrowserReference(origin, content, callback, drive, folder string, tr http.RoundTripper) (*BrowserConnection, error) {
	base, e := url.Parse(origin)
	media, me := url.Parse(content)
	back, be := url.Parse(callback)
	valid := func(u *url.URL, p string) bool {
		if u == nil || !isFixedHTTPSPath(u, p) || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return false
		}
		n, e := strconv.Atoi(u.Port())
		return e == nil && n >= 1024 && n <= 65535
	}
	if e != nil || me != nil || be != nil || !valid(base, "") || !valid(media, "") || !valid(back, alipanReferenceCallback) || tr == nil ||
		base.Port() == media.Port() || base.Port() == back.Port() || media.Port() == back.Port() {
		return nil, ErrInvalid
	}
	mk := func(token string) (BinaryReader, error) {
		return newAlipanReadContract(origin, content, token, drive, folder, tr, time.Now)
	}
	if _, e = mk("valid-fixture"); e != nil {
		return nil, e
	}
	httpClient := providerHTTP(tr)
	c := &BrowserConnection{provider: alipanReferenceProvider, folder: folder, reader: mk, clock: time.Now, referenceOrigin: origin}
	c.open = func(owner string, now time.Time) (string, *regionalConsent, error) {
		state, challenge, proof, e := newRegionalConsent(alipanReferenceProvider, owner, now, true)
		if e != nil {
			return "", nil, e
		}
		q := url.Values{"state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "redirect_uri": {callback}, "scope": {"user:base,file:all:read"}}
		return origin + "/owned-reference/consent?" + q.Encode(), proof, nil
	}
	c.exchange = func(ctx context.Context, proof *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
		if proof == nil || !providerID.MatchString(code) {
			return ephemeralGoogleGrant{}, ErrScope
		}
		verifier, ok := proof.consume(alipanReferenceProvider, owner, state, now)
		if !ok || verifier == "" {
			return ephemeralGoogleGrant{}, ErrScope
		}
		in := url.Values{"redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/owned-reference/exchange", bytes.NewBufferString(in.Encode()))
		if e != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, e := httpClient.Do(req)
		if e != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		var out struct {
			Access  string `json:"access_token"`
			Seconds int    `json:"expires_in"`
			Scope   string `json:"scope"`
		}
		if e = readJSON(response, &out); e != nil || len(out.Access) < 1 || len(out.Access) > 8192 || !bearer.MatchString(out.Access) || out.Seconds < 1 ||
			out.Seconds > 900 || out.Scope != "user:base,file:all:read" {
			return ephemeralGoogleGrant{}, ErrScope
		}
		checked, e := mk(out.Access)
		if e != nil {
			return ephemeralGoogleGrant{}, ErrScope
		}
		api, ok := checked.(*alipanReadContract)
		if !ok || api.checkGrant(ctx) != nil || ctx.Err() != nil {
			return ephemeralGoogleGrant{}, ErrScope
		}
		return ephemeralGoogleGrant{token: out.Access, expires: now.Add(time.Duration(out.Seconds) * time.Second)}, nil
	}
	return c, nil
}

// Download only sends an access token to the API; body bytes never survive a
// cancelled or expired lease. It is not a cloud-supplied SHA-256 attestation.
func (c *BrowserConnection) AlipanReferenceDownload(ctx context.Context, owner, id string) (Download, error) {
	if c.provider == alipanReferenceProvider && isAlipanViewHandle(id) {
		var out Download
		err := c.withAlipanFolderFile(ctx, owner, id, nil, func(_ context.Context, file Download) error {
			out = file
			out.Data = bytes.Clone(file.Data)
			return nil
		})
		if err != nil {
			clear(out.Data)
			return Download{}, err
		}
		return out, nil
	}
	if c.provider != alipanReferenceProvider || !c.archiveBusy.CompareAndSwap(false, true) {
		return Download{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, e := c.Download(ctx, owner, id)
	if e != nil {
		return Download{}, e
	}
	if ctx.Err() != nil {
		clear(out.Data)
		return Download{}, errors.Join(ErrScope, ctx.Err())
	}
	return out, nil
}
