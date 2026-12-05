// Package oidcauth verifies OIDC authorization-code authentication. It never
// creates Happy accounts, maps identities, or grants application authority.
package oidcauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var ErrInvalid = errors.New("oidc_authentication_failed")
var ErrConfig = errors.New("oidc_configuration_invalid")

// Config contains no credentials. Endpoint changes require a new Client and
// new, explicitly approved network pins; discovery can never expand these.
type Config struct {
	ProviderID            string   `json:"providerID"`
	Issuer                string   `json:"issuer"`
	ClientID              string   `json:"clientID"`
	RedirectURI           string   `json:"redirectURI"`
	AuthorizationEndpoint string   `json:"authorizationEndpoint"`
	TokenEndpoint         string   `json:"tokenEndpoint"`
	JWKSURI               string   `json:"jwksURI"`
	Algorithms            []string `json:"algorithms"`
	ClientAuth            string   `json:"clientAuth"` // none or client_secret_basic
	RequireResponseIssuer bool     `json:"requireResponseIssuer"`
}

// CredentialResolver supplies a freshly owned byte slice, cleared after use.
// The host must resolve protected credentials; they never belong in Config.
// Implementations are trusted capability adapters and must honor ctx deadlines.
type CredentialResolver interface {
	ResolveOIDCSecret(context.Context, string) ([]byte, error)
}
type Authorization struct {
	URL       string    `json:"url"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expiresAt"`
}
type Callback struct{ State, Code, Issuer, Error string }

// Claims are signed provider statements, not authorization or account-linking
// evidence. Email, including verified email, must never be used as account ID.
type Claims struct {
	Email               string
	EmailVerified       bool
	Name                string
	PreferredUsername   string
	IssuedAt, ExpiresAt time.Time
}
type VerifiedIdentity struct {
	issuer, subject, provider string
	claims                    Claims
}

func (v VerifiedIdentity) Issuer() string             { return v.issuer }
func (v VerifiedIdentity) Subject() string            { return v.subject }
func (v VerifiedIdentity) ProviderID() string         { return v.provider }
func (v VerifiedIdentity) Claims() Claims             { return v.claims }
func (v VerifiedIdentity) Verified() bool             { return v.issuer != "" && v.subject != "" }
func (VerifiedIdentity) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
func (VerifiedIdentity) Format(s fmt.State, _ rune)   { io.WriteString(s, "[verified OIDC identity]") }

type transaction struct {
	binding         [32]byte
	nonce, verifier string
	expires         time.Time
	inflight        bool
	ctx             context.Context
	cancel          context.CancelFunc
}
type Client struct {
	cfg          Config
	http         *http.Client
	transport    *http.Transport
	secrets      CredentialResolver
	now          func() time.Time
	mu           sync.Mutex
	closed       bool
	pending      map[string]*transaction
	keysMu       sync.Mutex
	keys         []jwk
	keysUntil    time.Time
	keysFetch    chan struct{}
	keysRevision uint64
}

func (*Client) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
func (*Client) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private OIDC client]") }
func New(cfg Config, policy NetworkPolicy, secrets CredentialResolver) (*Client, error) {
	if cfg.ProviderID == "" || len(cfg.ProviderID) > 128 || cfg.ClientID == "" || len(cfg.ClientID) > 512 || len(cfg.Algorithms) == 0 || len(cfg.Algorithms) > 3 {
		return nil, ErrConfig
	}
	for _, a := range cfg.Algorithms {
		if a != "RS256" && a != "ES256" && a != "EdDSA" {
			return nil, ErrConfig
		}
	}
	if cfg.ClientAuth == "" {
		cfg.ClientAuth = "none"
	}
	if cfg.ClientAuth != "none" && cfg.ClientAuth != "client_secret_basic" {
		return nil, ErrConfig
	}
	if cfg.ClientAuth != "none" && secrets == nil {
		return nil, ErrConfig
	}
	for _, s := range []string{cfg.Issuer, cfg.AuthorizationEndpoint, cfg.TokenEndpoint, cfg.JWKSURI} {
		if _, e := httpsURL(s); e != nil {
			return nil, ErrConfig
		}
	}
	if !validRedirect(cfg.RedirectURI) {
		return nil, ErrConfig
	}
	tr, e := pinnedTransport(policy, []string{discoveryURL(cfg.Issuer), cfg.TokenEndpoint, cfg.JWKSURI})
	if e != nil {
		return nil, e
	}
	cfg.Algorithms = append([]string(nil), cfg.Algorithms...)
	return &Client{cfg: cfg, http: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrInvalid }}, transport: tr, secrets: secrets, now: time.Now, pending: map[string]*transaction{}, keysFetch: make(chan struct{}, 1)}, nil
}
func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", ErrInvalid
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func binding(session string) ([32]byte, bool) {
	return sha256.Sum256([]byte(session)), session != "" && len(session) <= 512
}
func (c *Client) Begin(ctx context.Context, session string) (Authorization, error) {
	b, ok := binding(session)
	if !ok {
		return Authorization{}, ErrInvalid
	}
	state, e := randomValue()
	if e != nil {
		return Authorization{}, e
	}
	nonce, e := randomValue()
	if e != nil {
		return Authorization{}, e
	}
	verifier, e := randomValue()
	if e != nil {
		return Authorization{}, e
	}
	c.mu.Lock()
	now := c.now()
	c.pruneLocked(now)
	if c.closed || ctx.Err() != nil || len(c.pending) >= 256 {
		c.mu.Unlock()
		return Authorization{}, ErrInvalid
	}
	expires := now.Add(5 * time.Minute)
	txctx, txcancel := context.WithTimeout(context.Background(), 5*time.Minute)
	tx := &transaction{binding: b, nonce: nonce, verifier: verifier, expires: expires, ctx: txctx, cancel: txcancel}
	c.pending[state] = tx
	c.mu.Unlock()
	published := false
	defer func() {
		if !published {
			c.mu.Lock()
			if c.pending[state] == tx {
				delete(c.pending, state)
			}
			tx.cancel()
			c.mu.Unlock()
		}
	}()
	// Register before discovery: session invalidation must cancel starts that
	// are still waiting for metadata, not only already-published redirects.
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(txctx, cancel)
	defer stop()
	if e := c.discovery(work); e != nil {
		return Authorization{}, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.pending[state] != tx || work.Err() != nil || txctx.Err() != nil || !c.now().Before(expires) {
		return Authorization{}, ErrInvalid
	}
	h := sha256.Sum256([]byte(verifier))
	u, _ := url.Parse(c.cfg.AuthorizationEndpoint)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("scope", "openid")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	published = true
	return Authorization{URL: u.String(), State: state, ExpiresAt: expires}, nil
}

func (c *Client) pruneLocked(now time.Time) {
	for state, tx := range c.pending {
		if !now.Before(tx.expires) || tx.ctx.Err() != nil {
			tx.cancel()
			delete(c.pending, state)
		}
	}
}
func (c *Client) Cancel(session, state string) {
	b, ok := binding(session)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if tx := c.pending[state]; tx != nil && tx.binding == b {
		tx.cancel()
		delete(c.pending, state)
	}
}
func (c *Client) InvalidateSession(session string) {
	b, ok := binding(session)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for state, tx := range c.pending {
		if tx.binding == b {
			tx.cancel()
			delete(c.pending, state)
		}
	}
}
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	for state, tx := range c.pending {
		tx.cancel()
		delete(c.pending, state)
	}
	c.mu.Unlock()
	c.transport.CloseIdleConnections()
}
func (c *Client) Complete(ctx context.Context, session string, cb Callback) (VerifiedIdentity, error) {
	b, ok := binding(session)
	if !ok || len(cb.State) != 43 {
		return VerifiedIdentity{}, ErrInvalid
	}
	c.mu.Lock()
	c.pruneLocked(c.now())
	tx := c.pending[cb.State]
	if c.closed || tx == nil || tx.binding != b || tx.inflight {
		c.mu.Unlock()
		return VerifiedIdentity{}, ErrInvalid
	}
	tx.inflight = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.pending[cb.State] == tx {
			delete(c.pending, cb.State)
		}
		tx.cancel()
		c.mu.Unlock()
	}()
	if cb.Error != "" || cb.Code == "" || len(cb.Code) > 4096 || (cb.Issuer != "" && cb.Issuer != c.cfg.Issuer) || (c.cfg.RequireResponseIssuer && cb.Issuer == "") {
		return VerifiedIdentity{}, ErrInvalid
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(tx.ctx, cancel)
	defer stop()
	token, e := c.exchange(work, cb.Code, tx.verifier)
	if e != nil {
		return VerifiedIdentity{}, ErrInvalid
	}
	result, e := c.verify(work, token, tx.nonce)
	if e != nil {
		return VerifiedIdentity{}, ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.pending[cb.State] != tx || tx.ctx.Err() != nil || work.Err() != nil || !c.now().Before(tx.expires) {
		return VerifiedIdentity{}, ErrInvalid
	}
	return result, nil
}
func (c *Client) exchange(ctx context.Context, code, verifier string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.cfg.RedirectURI}, "code_verifier": {verifier}}
	if c.cfg.ClientAuth == "none" {
		form.Set("client_id", c.cfg.ClientID)
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if e != nil {
		return "", ErrInvalid
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientAuth == "client_secret_basic" {
		secret, e := c.secrets.ResolveOIDCSecret(ctx, c.cfg.ProviderID)
		if e != nil {
			clear(secret)
			return "", ErrInvalid
		}
		if len(secret) == 0 || len(secret) > 8192 {
			clear(secret)
			return "", ErrInvalid
		}
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(string(secret)))
		clear(secret)
	}
	raw, e := c.fetch(req)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	var token struct {
		IDToken   string `json:"id_token"`
		TokenType string `json:"token_type"`
		Error     string `json:"error"`
	}
	if strictDecode(raw, &token) != nil || token.Error != "" || token.IDToken == "" || len(token.IDToken) > 32768 || !strings.EqualFold(token.TokenType, "Bearer") {
		return "", ErrInvalid
	}
	return token.IDToken, nil
}
func (c *Client) fetch(req *http.Request) ([]byte, error) {
	// Requests are generated exclusively from the immutable exact endpoint set.
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrInvalid
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrInvalid
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 128*1024+1))
	if e != nil || len(raw) > 128*1024 {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}

var _ json.Marshaler = (*Client)(nil)
