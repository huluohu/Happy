package onedrive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var ErrConsent = errors.New("onedrive read-only consent could not be completed")

const personalAuthority = "https://login.microsoftonline.com/consumers/oauth2/v2.0"
const readScope = "Files.Read"

type OAuth struct {
	authority, clientID, clientSecret, callback string
	http                                        *http.Client
}
type Consent struct {
	URL                      string
	oauth                    *OAuth
	session, state, verifier string
	expires                  time.Time
	mu                       sync.Mutex
	used                     bool
}
type Grant struct {
	AccessToken string
	ExpiresAt   time.Time
}

// NewPersonalOAuth fixes the authority to Microsoft's personal-account
// endpoint. It does not contact Microsoft or request refresh privileges.
// The secret is provisioned only to Happy's management server.
func NewPersonalOAuth(clientID, clientSecret, callback string, transport ...http.RoundTripper) (*OAuth, error) {
	if clientSecret == "" || len(transport) > 1 {
		return nil, ErrConsent
	}
	var audited http.RoundTripper
	if len(transport) == 1 {
		audited = transport[0]
	}
	return newOAuth(personalAuthority, clientID, clientSecret, callback, audited)
}
func newOAuth(authority, clientID, secret, callback string, tr http.RoundTripper) (*OAuth, error) {
	auth, e := httpsURL(authority)
	if e != nil || auth.RawQuery != "" || auth.ForceQuery || auth.EscapedPath() != "/consumers/oauth2/v2.0" {
		return nil, ErrConsent
	}
	cb, e := httpsURL(callback)
	if e != nil || cb.RawQuery != "" || cb.ForceQuery || cb.EscapedPath() != "/api/onedrive/oauth/callback" {
		return nil, ErrConsent
	}
	if !idPattern.MatchString(clientID) || (secret != "" && (len(secret) > 8192 || !tokenPattern.MatchString(secret))) {
		return nil, ErrConsent
	}
	if tr == nil {
		tr = &http.Transport{ForceAttemptHTTP2: true}
	}
	return &OAuth{authority: auth.String(), clientID: clientID, clientSecret: secret, callback: cb.String(), http: &http.Client{Timeout: 12 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func nonce() (string, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrConsent
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Start prepares the authorization link without calling the provider.
func (o *OAuth) Start(ownerSession string) (*Consent, error) {
	if ownerSession == "" || len(ownerSession) > 1024 {
		return nil, ErrConsent
	}
	state, e := nonce()
	if e != nil {
		return nil, e
	}
	verifier, e := nonce()
	if e != nil {
		return nil, e
	}
	s := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "response_mode": {"query"}, "client_id": {o.clientID},
		"redirect_uri": {o.callback}, "scope": {readScope}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(s[:])}, "code_challenge_method": {"S256"},
	}
	return &Consent{URL: o.authority + "/authorize?" + q.Encode(), oauth: o, session: ownerSession, state: state, verifier: verifier, expires: time.Now().Add(5 * time.Minute)}, nil
}

// Cancel consumes a pending grant locally, preventing future exchange.
func (a *Consent) Cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.used = true
	a.verifier = ""
}

func (a *Consent) Exchange(ctx context.Context, ownerSession, state, code string) (Grant, error) {
	if ctx.Err() != nil || ownerSession == "" || len(ownerSession) > 1024 || len(state) != 43 || len(code) > 8192 || !tokenPattern.MatchString(code) {
		return Grant{}, ErrConsent
	}
	a.mu.Lock()
	if a.used || !time.Now().Before(a.expires) || subtle.ConstantTimeCompare([]byte(a.session), []byte(ownerSession)) != 1 || subtle.ConstantTimeCompare([]byte(a.state), []byte(state)) != 1 {
		a.mu.Unlock()
		return Grant{}, ErrConsent
	}
	a.used = true
	verifier := a.verifier
	a.verifier = ""
	a.mu.Unlock()
	o := a.oauth
	form := url.Values{"client_id": {o.clientID}, "redirect_uri": {o.callback}, "scope": {readScope}, "grant_type": {"authorization_code"}, "code_verifier": {verifier}, "code": {code}}
	if o.clientSecret != "" {
		form.Set("client_secret", o.clientSecret)
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, o.authority+"/token", strings.NewReader(form.Encode()))
	if e != nil {
		return Grant{}, ErrConsent
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, e := o.http.Do(req)
	if e != nil {
		return Grant{}, ErrConsent
	}
	v, e := decodeOAuthResponse(resp)
	if e != nil || v.Identity != "" || !strings.EqualFold(v.Type, "Bearer") || (v.Scope != readScope && v.Scope != "https://graph.microsoft.com/"+readScope) || v.Expiry < 1 || v.Expiry > 86400 || len(v.Access) > 16384 || !tokenPattern.MatchString(v.Access) {
		return Grant{}, ErrConsent
	}
	return Grant{AccessToken: v.Access, ExpiresAt: time.Now().Add(time.Duration(v.Expiry) * time.Second)}, nil
}
