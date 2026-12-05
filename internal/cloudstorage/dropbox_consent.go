package cloudstorage

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const dropboxCallback = "/api/cloud-storage/dropbox/oauth/callback"
const dropboxToken = dropboxAPI + "/oauth2/token"
const dropboxScopes = "files.metadata.read files.content.read"

type dropboxConsent struct {
	id, secret, callback, tokenURL string
	http                           *http.Client
	write                          bool
}

func (*dropboxConsent) String() string     { return "[Dropbox consent settings redacted]" }
func (o *dropboxConsent) GoString() string { return o.String() }
func newDropboxConsent(id, secret, callback, endpoint string, tr http.RoundTripper) (*dropboxConsent, error) {
	return setupDropboxConsent(id, secret, callback, endpoint, tr, false)
}

func newDropboxWriteConsent(id, secret, callback, endpoint string, tr http.RoundTripper) (*dropboxConsent, error) {
	return setupDropboxConsent(id, secret, callback, endpoint, tr, true)
}
func setupDropboxConsent(id, secret, callback, endpoint string, tr http.RoundTripper, write bool) (*dropboxConsent, error) {
	wanted := dropboxCallback
	if write {
		wanted = "/api/cloud-storage/dropbox/write/oauth/callback"
	}
	c, e := url.Parse(callback)
	if e != nil || !isFixedHTTPSPath(c, wanted) || !providerID.MatchString(id) || len(secret) > 4096 || !bearer.MatchString(secret) {
		return nil, ErrInvalid
	}
	x, e := url.Parse(endpoint)
	if e != nil || !isFixedHTTPSPath(x, "/oauth2/token") || tr == nil && endpoint != dropboxToken {
		return nil, ErrInvalid
	}
	return &dropboxConsent{id, secret, callback, endpoint, providerHTTP(tr), write}, nil
}
func (o *dropboxConsent) intent() (string, string) {
	if o.write {
		return "dropbox-write", dropboxWriteScope
	}
	return "dropbox", dropboxScopes
}
func (o *dropboxConsent) begin(owner string, now time.Time) (string, *regionalConsent, error) {
	provider, scope := o.intent()
	state, challenge, h, e := newRegionalConsent(provider, owner, now, true)
	if e != nil {
		return "", nil, e
	}
	q := url.Values{"response_type": {"code"}, "client_id": {o.id}, "redirect_uri": {o.callback}, "state": {state}, "scope": {scope}, "token_access_type": {"online"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	return "https://www.dropbox.com/oauth2/authorize?" + q.Encode(), h, nil
}
func (o *dropboxConsent) exchange(ctx context.Context, h *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
	if o.write {
		return ephemeralGoogleGrant{}, ErrInvalid
	}
	grant, e := o.exchangeAccount(ctx, h, owner, state, code, now)
	if e != nil {
		return ephemeralGoogleGrant{}, e
	}
	return ephemeralGoogleGrant{token: grant.token, expires: grant.expires}, nil
}

func (o *dropboxConsent) exchangeAccount(ctx context.Context, h *regionalConsent, owner, state, code string, now time.Time) (dropboxAccountGrant, error) {
	if h == nil || ctx == nil || ctx.Err() != nil || len(code) > 8192 || !bearer.MatchString(code) {
		return dropboxAccountGrant{}, ErrInvalid
	}
	provider, scope := o.intent()
	verifier, ok := h.consume(provider, owner, state, now)
	if !ok || verifier == "" {
		return dropboxAccountGrant{}, ErrInvalid
	}
	q := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {o.callback}, "client_id": {o.id}, "client_secret": {o.secret}}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, o.tokenURL, strings.NewReader(q.Encode()))
	if e != nil {
		return dropboxAccountGrant{}, ErrProvider
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, e := o.http.Do(req)
	if e != nil {
		return dropboxAccountGrant{}, ErrProvider
	}
	var out struct {
		Token   string `json:"access_token"`
		Kind    string `json:"token_type"`
		Grants  string `json:"scope"`
		Seconds int    `json:"expires_in"`
		Refresh string `json:"refresh_token"`
		Account string `json:"account_id"`
		Team    string `json:"team_id"`
	}
	if e = readJSON(resp, &out); e != nil || !strings.EqualFold(out.Kind, "bearer") || !bearer.MatchString(out.Token) || len(out.Token) > 16384 || out.Seconds < 1 || out.Seconds > 86400 || out.Refresh != "" {
		return dropboxAccountGrant{}, ErrProvider
	}
	if out.Team != "" || out.Account != "" && !dropboxUserAccount.MatchString(out.Account) || o.write && out.Account == "" {
		return dropboxAccountGrant{}, ErrProvider
	}
	scopes := strings.Fields(out.Grants)
	if o.write {
		if len(scopes) != 1 || scopes[0] != dropboxWriteScope {
			return dropboxAccountGrant{}, ErrProvider
		}
	} else if len(scopes) != 2 || !(scopes[0] == "files.metadata.read" && scopes[1] == "files.content.read" || scopes[1] == "files.metadata.read" && scopes[0] == "files.content.read") {
		return dropboxAccountGrant{}, ErrProvider
	}
	return dropboxAccountGrant{out.Token, out.Account, o.id, scope, now.Add(time.Duration(out.Seconds) * time.Second)}, nil
}

// NewDropboxBrowser is only supplied an App Folder app by the operator; the
// separate Dropbox console registration sets the provider's namespace access.
func NewDropboxBrowser(id, secret, callback, folder string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if len(audited) > 1 || !dropboxPath(folder) {
		return nil, ErrInvalid
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	o, e := newDropboxConsent(id, secret, callback, dropboxToken, tr)
	if e != nil {
		return nil, e
	}
	return &BrowserConnection{provider: "dropbox", folder: folder, clock: time.Now, open: o.begin, exchange: o.exchange, reader: func(token string) (BinaryReader, error) {
		return newDropboxCatalog(dropboxAPI, dropboxContent, folder, token, tr)
	}}, nil
}
