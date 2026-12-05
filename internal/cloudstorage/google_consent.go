package cloudstorage

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	googleAuthorize = "https://accounts.google.com/o/oauth2/v2/auth"
	googleToken     = "https://oauth2.googleapis.com/token"
	googleDriveFile = "https://www.googleapis.com/auth/drive.file"
	googleCallback  = "/api/cloud-storage/google/oauth/callback"
)

var googleClientID = regexp.MustCompile(`^[0-9A-Za-z_-]{1,192}\.apps\.googleusercontent\.com$`)

type googleConsent struct {
	clientID, secret, callback, tokenURL string
	http                                 *http.Client
}

func (*googleConsent) String() string     { return "[Google consent settings redacted]" }
func (o *googleConsent) GoString() string { return o.String() }

type ephemeralGoogleGrant struct {
	owned115PairBinding string
	token               string
	expires             time.Time
}

func (ephemeralGoogleGrant) String() string     { return "[Google access grant redacted]" }
func (g ephemeralGoogleGrant) GoString() string { return g.String() }

// Configure at the product boundary with the exact registered management
// callback and googleToken. Only owned tests can use a different transport.
func newGoogleConsent(clientID, secret, callback, tokenURL string, tr http.RoundTripper) (*googleConsent, error) {
	cb, err := url.Parse(callback)
	if err != nil || !isFixedHTTPSPath(cb, googleCallback) || !googleClientID.MatchString(clientID) ||
		len(secret) > 4096 || !bearer.MatchString(secret) {
		return nil, ErrInvalid
	}
	endpoint, err := url.Parse(tokenURL)
	if err != nil || !isFixedHTTPSPath(endpoint, "/token") || (tr == nil && tokenURL != googleToken) {
		return nil, ErrInvalid
	}
	return &googleConsent{clientID: clientID, secret: secret, callback: callback, tokenURL: tokenURL, http: providerHTTP(tr)}, nil
}

func isFixedHTTPSPath(u *url.URL, path string) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.Opaque == "" && u.User == nil &&
		u.EscapedPath() == path && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func (o *googleConsent) begin(owner string, now time.Time) (string, *regionalConsent, error) {
	state, challenge, h, err := newRegionalConsent("google", owner, now, true)
	if err != nil {
		return "", nil, err
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {o.clientID}, "redirect_uri": {o.callback},
		"scope": {googleDriveFile}, "access_type": {"online"}, "state": {state},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	return googleAuthorize + "?" + q.Encode(), h, nil
}

func (o *googleConsent) exchange(ctx context.Context, h *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
	if h == nil || ctx.Err() != nil || len(code) > 8192 || !bearer.MatchString(code) {
		return ephemeralGoogleGrant{}, ErrInvalid
	}
	verifier, ok := h.consume("google", owner, state, now)
	if !ok || verifier == "" {
		return ephemeralGoogleGrant{}, ErrInvalid
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {o.clientID}, "client_secret": {o.secret},
		"redirect_uri": {o.callback}, "code": {code}, "code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := o.http.Do(req)
	if err != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	var v struct {
		Access  string `json:"access_token"`
		Type    string `json:"token_type"`
		Scope   string `json:"scope"`
		Expires int    `json:"expires_in"`
		Refresh string `json:"refresh_token"`
	}
	if err := readJSON(resp, &v); err != nil || len(v.Access) > 16384 || !bearer.MatchString(v.Access) ||
		!strings.EqualFold(v.Type, "Bearer") || strings.TrimSpace(v.Scope) != googleDriveFile ||
		v.Expires < 1 || v.Expires > 3600 || v.Refresh != "" {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	// The exchange can take network time; an earlier deadline is safe.
	return ephemeralGoogleGrant{token: v.Access, expires: now.Add(time.Second * time.Duration(v.Expires))}, nil
}
