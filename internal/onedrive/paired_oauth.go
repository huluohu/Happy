package onedrive

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const writeScope = "Files.ReadWrite"
const microsoftConsumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
const microsoftConsumerIssuer = "https://login.microsoftonline.com/" + microsoftConsumerTenant + "/v2.0"
const microsoftConsumerKeys = "https://login.microsoftonline.com/consumers/discovery/v2.0/keys"

type pairedOAuth struct {
	authority, keys, app, secret, callback string
	write                                  bool
	client                                 *http.Client
}
type pairedConsent struct {
	URL                      string
	oauth                    *pairedOAuth
	session                  [32]byte
	state, verifier, idNonce string
	deadline                 time.Time
	mu                       sync.Mutex
	used                     bool
}
type pairedGrant struct {
	app, object, token string
	session            [32]byte
	write              bool
	expires            time.Time
	mu                 sync.Mutex
	consumed           bool
}
type pairedTokens struct {
	read, write, accountBinding string
	session                     [32]byte
	expires                     time.Time
}

func (*pairedOAuth) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private OneDrive OAuth registration]")
}
func (*pairedConsent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private OneDrive grant intent]")
}
func (*pairedGrant) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private verified OneDrive grant]")
}
func (pairedTokens) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private paired OneDrive grants]")
}

// newPairedOAuth is used with Microsoft's fixed consumer endpoints, or a
// same-origin owned TLS fixture. The ordinary read-only entry is separate.
func newPairedOAuth(authority, keys, app, secret, callback string, write bool, tr http.RoundTripper) (*pairedOAuth, error) {
	a, e := httpsURL(authority)
	if e != nil || a.EscapedPath() != "/consumers/oauth2/v2.0" || a.RawQuery != "" || a.ForceQuery {
		return nil, ErrConsent
	}
	k, e := httpsURL(keys)
	if e != nil || k.EscapedPath() != "/consumers/discovery/v2.0/keys" || k.RawQuery != "" || k.ForceQuery || !strings.EqualFold(k.Host, a.Host) {
		return nil, ErrConsent
	}
	cb, e := httpsURL(callback)
	if e != nil || cb.EscapedPath() != "/api/onedrive/upload/oauth/callback" || cb.RawQuery != "" || cb.ForceQuery || !idPattern.MatchString(app) || len(secret) > 8192 || !tokenPattern.MatchString(secret) {
		return nil, ErrConsent
	}
	if tr == nil {
		tr = &http.Transport{ForceAttemptHTTP2: true}
	}
	return &pairedOAuth{authority: a.String(), keys: k.String(), app: app, secret: secret, callback: cb.String(), write: write, client: &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (o *pairedOAuth) fileScope() string {
	if o.write {
		return writeScope
	}
	return readScope
}
func (o *pairedOAuth) scopes() string { return "openid profile " + o.fileScope() }

func (o *pairedOAuth) begin(ownerSession string) (*pairedConsent, error) {
	if ownerSession == "" || len(ownerSession) > 1024 {
		return nil, ErrConsent
	}
	state, e := nonce()
	if e != nil {
		return nil, e
	}
	pkce, e := nonce()
	if e != nil {
		return nil, e
	}
	identityNonce, e := nonce()
	if e != nil {
		return nil, e
	}
	hash := sha256.Sum256([]byte(pkce))
	q := url.Values{"response_type": {"code"}, "response_mode": {"query"}, "client_id": {o.app}, "redirect_uri": {o.callback}, "scope": {o.scopes()},
		"state": {state}, "nonce": {identityNonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(hash[:])}, "code_challenge_method": {"S256"}}
	return &pairedConsent{URL: o.authority + "/authorize?" + q.Encode(), oauth: o, session: sha256.Sum256([]byte(ownerSession)), state: state, verifier: pkce, idNonce: identityNonce, deadline: time.Now().Add(5 * time.Minute)}, nil
}
func (a *pairedConsent) cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.used = true
	a.verifier = ""
	a.idNonce = ""
}
func (a *pairedConsent) exchange(ctx context.Context, ownerSession, state, code string) (*pairedGrant, error) {
	if ctx == nil || ctx.Err() != nil || ownerSession == "" || len(ownerSession) > 1024 || len(state) != 43 || len(code) > 8192 || !tokenPattern.MatchString(code) {
		return nil, ErrConsent
	}
	owner := sha256.Sum256([]byte(ownerSession))
	a.mu.Lock()
	if a.used || !time.Now().Before(a.deadline) || subtle.ConstantTimeCompare(owner[:], a.session[:]) != 1 || subtle.ConstantTimeCompare([]byte(state), []byte(a.state)) != 1 {
		a.mu.Unlock()
		return nil, ErrConsent
	}
	a.used = true
	verifier, idNonce := a.verifier, a.idNonce
	a.verifier = ""
	a.idNonce = ""
	a.mu.Unlock()
	o := a.oauth
	form := url.Values{"client_id": {o.app}, "client_secret": {o.secret}, "redirect_uri": {o.callback}, "scope": {o.scopes()}, "grant_type": {"authorization_code"}, "code_verifier": {verifier}, "code": {code}}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, o.authority+"/token", strings.NewReader(form.Encode()))
	if e != nil {
		return nil, ErrConsent
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, e := o.client.Do(req)
	if e != nil {
		return nil, ErrConsent
	}
	v, e := decodeOAuthResponse(resp)
	if e != nil || !strings.EqualFold(v.Type, "Bearer") || len(v.Access) > 16384 || !tokenPattern.MatchString(v.Access) || v.Expiry < 1 || v.Expiry > 86400 || !validPairedScope(v.Scope, o.write) {
		return nil, ErrConsent
	}
	issuedAt := time.Now()
	account, identityExpiry, e := o.verifyIdentity(ctx, v.Identity, v.Access, idNonce, issuedAt)
	if e != nil {
		return nil, ErrConsent
	}
	expires := issuedAt.Add(time.Duration(v.Expiry) * time.Second)
	if identityExpiry.Before(expires) {
		expires = identityExpiry
	}
	if ctx.Err() != nil || !time.Now().Before(expires) {
		return nil, ErrConsent
	}
	return &pairedGrant{app: o.app, object: account, token: v.Access, session: owner, write: o.write, expires: expires}, nil
}
func validPairedScope(raw string, write bool) bool {
	if len(raw) > 512 {
		return false
	}
	seen := map[string]bool{}
	for _, part := range strings.Fields(raw) {
		name := strings.TrimPrefix(part, "https://graph.microsoft.com/")
		if seen[name] {
			return false
		}
		switch name {
		case "openid", "profile":
			if part != name {
				return false
			}
		case readScope:
		case writeScope:
			if !write {
				return false
			}
		default:
			return false
		}
		seen[name] = true
	}
	if write {
		return seen[writeScope]
	}
	return seen[readScope]
}

// An identity only pairs if both independent app audiences produced valid
// signed personal-tenant identities for the same immutable account object.
func bindPairedGrants(read, write *pairedGrant) (pairedTokens, error) {
	if read == nil || write == nil || read == write || read.write || !write.write {
		return pairedTokens{}, ErrConsent
	}
	read.mu.Lock()
	defer read.mu.Unlock()
	write.mu.Lock()
	defer write.mu.Unlock()
	now := time.Now()
	if read.consumed || write.consumed || read.app == write.app || read.object != write.object || read.object == "" || read.session != write.session || read.token == write.token || read.token == "" || write.token == "" || !now.Before(read.expires) || !now.Before(write.expires) {
		return pairedTokens{}, ErrConsent
	}
	expires := read.expires
	if write.expires.Before(expires) {
		expires = write.expires
	}
	binding := sha256.Sum256([]byte(microsoftConsumerIssuer + "\x00" + microsoftConsumerTenant + "\x00" + read.object))
	out := pairedTokens{read: read.token, write: write.token, accountBinding: hex.EncodeToString(binding[:]), session: read.session, expires: expires}
	read.consumed, write.consumed = true, true
	read.token, write.token = "", ""
	return out, nil
}
