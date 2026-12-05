package mcpcatalog

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sync"
	"time"
)

const BrowserOAuthCallbackPath = "/api/mcp/external/oauth/callback"

var browserOAuthHost = regexp.MustCompile(`^[A-Za-z0-9.\[\]:-]+$`)

// BrowserOAuthAttempt owns one bounded consent handoff. Nothing from the
// callback contacts the provider or goes to management JS.
type BrowserOAuthAttempt struct {
	mu                              sync.Mutex
	p                               *NativeOAuthProfile
	metadata                        nativeOAuthMetadata
	redirect, verifier, state, code string
	deadline                        time.Time
	consumed, denied                bool
}

func (*BrowserOAuthAttempt) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[private MCP browser OAuth attempt]")
}
func ValidBrowserOAuthRedirect(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.String() == raw && u.Scheme == "https" && u.Hostname() != "" && browserOAuthHost.MatchString(u.Host) &&
		u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.RawPath == "" && u.Fragment == "" && u.Path == BrowserOAuthCallbackPath
}

// BeginBrowser reads only the configured HTTPS provider metadata. The caller
// supplies the pre-registered callback from its own trusted management origin.
func (p *NativeOAuthProfile) BeginBrowser(ctx context.Context, redirect string) (*BrowserOAuthAttempt, string, error) {
	if p == nil || p.authority == nil || ctx == nil || ctx.Err() != nil || !ValidBrowserOAuthRedirect(redirect) {
		return nil, "", ErrOAuthProfile
	}
	client, closeTransport := p.authority.makeClient()
	defer closeTransport()
	metadata, e := p.readMetadata(ctx, client.Transport)
	if e != nil {
		return nil, "", e
	}
	state, e := oauthRandom()
	if e != nil {
		return nil, "", errOAuthCallback
	}
	verifier, e := oauthRandom()
	if e != nil {
		return nil, "", errOAuthCallback
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {p.clientID}, "redirect_uri": {redirect}, "resource": {p.authority.endpoint},
		"scope": {p.scope}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	return &BrowserOAuthAttempt{p: p, metadata: metadata, redirect: redirect, state: state, verifier: verifier, deadline: time.Now().Add(2 * time.Minute)}, metadata.authorize + "?" + q.Encode(), nil
}

// StageCallback validates one provider response and stores the code ephemerally.
// Cancellation and denial issue no token requests. State needed for retrieval
// remains at the owner-session boundary, rather than in the callback page.
func (a *BrowserOAuthAttempt) StageCallback(raw string) error {
	if a == nil || len(raw) > 8192 {
		return errOAuthCallback
	}
	q, e := url.ParseQuery(raw)
	if e != nil {
		return errOAuthCallback
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.consumed || a.denied || a.code != "" || !time.Now().Before(a.deadline) ||
		len(q["state"]) != 1 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(a.state)) != 1 {
		return errOAuthCallback
	}
	if iss, found := q["iss"]; (found && (len(iss) != 1 || iss[0] != a.p.issuer)) || (!found && a.metadata.requireIssuer) {
		return errOAuthCallback
	}
	for k, v := range q {
		if len(v) != 1 || (k != "iss" && k != "state" && k != "code" && k != "error") {
			return errOAuthCallback
		}
	}
	if q.Get("error") == "access_denied" && q["code"] == nil {
		a.denied = true
		return nil
	}
	code := q.Get("code")
	if q["error"] != nil || len(code) < 1 || len(code) > 2048 || !oauthCode.MatchString(code) {
		return errOAuthCallback
	}
	a.code = code
	return nil
}

func (a *BrowserOAuthAttempt) Status() string {
	if a == nil {
		return "expired"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.consumed:
		return "consumed"
	case !time.Now().Before(a.deadline):
		return "expired"
	case a.denied:
		return "denied"
	case a.code != "":
		return "ready"
	default:
		return "waiting"
	}
}

// Finish consumes the staged code at most once. The caller must re-check
// the exact owner and local pending profile before exchanging or publishing.
func (a *BrowserOAuthAttempt) Finish(ctx context.Context, stillApproved func() error) (OAuthAccess, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || stillApproved == nil {
		return OAuthAccess{}, errOAuthCallback
	}
	a.mu.Lock()
	if a.consumed || a.denied || a.code == "" || !time.Now().Before(a.deadline) {
		a.mu.Unlock()
		return OAuthAccess{}, errOAuthCallback
	}
	a.consumed = true
	code, verifier := a.code, a.verifier
	a.code, a.verifier, a.state = "", "", ""
	a.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, a.deadline)
	defer cancel()
	if ctx.Err() != nil || stillApproved() != nil {
		return OAuthAccess{}, errOAuthCallback
	}
	client, closeTransport := a.p.authority.makeClient()
	defer closeTransport()
	return a.p.exchange(ctx, client.Transport, a.metadata.token, a.redirect, verifier, code, false)
}
