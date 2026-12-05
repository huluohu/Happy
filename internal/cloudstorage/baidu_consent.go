package cloudstorage

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	baiduAuthorize = "https://openapi.baidu.com/oauth/2.0/authorize"
	baiduTokenURL  = "https://openapi.baidu.com/oauth/2.0/token"
	baiduCallback  = "/api/cloud-storage/baidu/oauth/callback"
)

type baiduConsent struct {
	id, secret, callback, tokenURL string
	http                           *http.Client
}

func (*baiduConsent) String() string     { return "[Baidu consent settings redacted]" }
func (o *baiduConsent) GoString() string { return o.String() }

func newBaiduConsent(id, secret, callback, endpoint string, tr http.RoundTripper) (*baiduConsent, error) {
	cb, e := url.Parse(callback)
	if e != nil || !isFixedHTTPSPath(cb, baiduCallback) || !providerID.MatchString(id) || !bearer.MatchString(secret) || len(secret) > 4096 {
		return nil, ErrInvalid
	}
	u, e := url.Parse(endpoint)
	if e != nil || !isFixedHTTPSPath(u, "/oauth/2.0/token") || (tr == nil && endpoint != baiduTokenURL) {
		return nil, ErrInvalid
	}
	return &baiduConsent{id, secret, callback, endpoint, providerHTTP(tr)}, nil
}
func (o *baiduConsent) begin(owner string, now time.Time) (string, *regionalConsent, error) {
	state, _, h, e := newRegionalConsent("baidu", owner, now, false)
	if e != nil {
		return "", nil, e
	}
	q := url.Values{"response_type": {"code"}, "client_id": {o.id}, "redirect_uri": {o.callback}, "scope": {"basic,netdisk"}, "state": {state}}
	return baiduAuthorize + "?" + q.Encode(), h, nil
}
func (o *baiduConsent) exchange(ctx context.Context, h *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
	if ctx.Err() != nil || h == nil || len(code) > 8192 || !bearer.MatchString(code) {
		return ephemeralGoogleGrant{}, ErrInvalid
	}
	if _, ok := h.consume("baidu", owner, state, now); !ok {
		return ephemeralGoogleGrant{}, ErrInvalid
	}
	q := url.Values{"grant_type": {"authorization_code"}, "client_id": {o.id}, "client_secret": {o.secret}, "redirect_uri": {o.callback}, "code": {code}}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, o.tokenURL+"?"+q.Encode(), nil)
	if e != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	req.Close = true
	req.Header.Set("Accept", "application/json")
	resp, e := o.http.Do(req)
	if e != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	var v struct {
		Access  string `json:"access_token"`
		Scope   string `json:"scope"`
		Expires int    `json:"expires_in"`
		Error   string `json:"error"`
	}
	if e = readJSON(resp, &v); e != nil || v.Error != "" || !baiduScope(v.Scope) || !bearer.MatchString(v.Access) || len(v.Access) > 16384 || v.Expires < 1 || v.Expires > 31*86400 {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	return ephemeralGoogleGrant{token: v.Access, expires: now.Add(time.Duration(v.Expires) * time.Second)}, nil // Never keep a refresh token.
}

func baiduScope(raw string) bool {
	netdisk, basic := false, false
	for _, s := range strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' }) {
		switch s {
		case "netdisk":
			if netdisk {
				return false
			}
			netdisk = true
		case "basic":
			if basic {
				return false
			}
			basic = true
		default:
			return false
		}
	}
	return netdisk
}

func NewBaiduBrowser(id, secret, callback, folder string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if len(audited) > 1 {
		return nil, ErrInvalid
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	o, e := newBaiduConsent(id, secret, callback, baiduTokenURL, tr)
	if e != nil {
		return nil, e
	}
	reader := func(token string) (BinaryReader, error) {
		return newBaiduApprovedCatalog(baiduAPIOrigin, folder, token, tr)
	}
	if _, e = reader("validation"); e != nil {
		return nil, e
	}
	return &BrowserConnection{provider: "baidu", folder: folder, clock: time.Now, open: o.begin, exchange: o.exchange, reader: reader}, nil
}

func NewGoogleBrowser(id, secret, callback, folder string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if len(audited) > 1 {
		return nil, ErrInvalid
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	o, e := newGoogleConsent(id, secret, callback, googleToken, tr)
	if e != nil {
		return nil, e
	}
	reader := func(token string) (BinaryReader, error) {
		return newGooglePickerCatalog(googleDriveOrigin, folder, token, tr)
	}
	if _, e = reader("validation"); e != nil {
		return nil, e
	}
	return &BrowserConnection{provider: "google", folder: folder, clock: time.Now, open: o.begin, exchange: o.exchange, reader: reader}, nil
}
