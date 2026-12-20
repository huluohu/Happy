package cloudstorage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The owned constructor admits only loopback fixtures. The official read
// constructor separately pins the OpenAPI host and official QR origins.
type alipanQRContract struct {
	api, qrOrigin, client string
	http                  *http.Client
	clock                 func() time.Time
	ownedWrite, official  bool
	expectedUser          string
}

type alipanQRPending struct {
	mu                          sync.Mutex
	key, owner, sid, pkce, link string
	deadline, next              time.Time
	busy, used                  bool
	ctx                         context.Context
	cancel                      context.CancelFunc
}
type alipanQRStatus struct {
	State string
	Grant ephemeralGoogleGrant
}

func newAlipanQRContract(api, qrOrigin, client string, tr http.RoundTripper, clock func() time.Time) (*alipanQRContract, error) {
	a, e := httpsOrigin(api)
	b, f := httpsOrigin(qrOrigin)
	if e != nil || f != nil || tr == nil || clock == nil || !providerID.MatchString(client) {
		return nil, ErrInvalid
	}
	for _, base := range []string{a, b} {
		u, e := url.Parse(base)
		if e != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Port() == "" {
			return nil, ErrInvalid
		}
	}
	return &alipanQRContract{api: a, qrOrigin: b, client: client, http: providerHTTP(tr), clock: clock}, nil
}
func (a *alipanQRContract) json(ctx context.Context, method, endpoint string, input, output any) error {
	var body *bytes.Reader
	if input == nil {
		body = bytes.NewReader(nil)
	} else {
		b, e := json.Marshal(input)
		if e != nil {
			return ErrInvalid
		}
		defer clear(b)
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, a.api+endpoint, body)
	if e != nil {
		return ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, e := a.http.Do(req)
	if e != nil {
		return ErrProvider
	}
	return readJSON(r, output)
}

func (a *alipanQRContract) begin(ctx context.Context, owner string) (*alipanQRPending, error) {
	if ctx == nil || ctx.Err() != nil || owner == "" {
		return nil, ErrScope
	}
	var random [64]byte
	defer clear(random[:])
	if _, e := rand.Read(random[:]); e != nil {
		return nil, ErrProvider
	}
	key := base64.RawURLEncoding.EncodeToString(random[:32])
	verifier := base64.RawURLEncoding.EncodeToString(random[32:])
	challenge := sha256.Sum256([]byte(verifier))
	started := a.clock()
	scopes := []string{"user:base", "file:all:read"}
	if a.ownedWrite {
		scopes = append(scopes, "file:all:write")
	}
	var out struct {
		Link string `json:"qrCodeUrl"`
		SID  string `json:"sid"`
	}
	if e := a.json(ctx, http.MethodPost, "/oauth/authorize/qrcode", map[string]any{
		"client_id": a.client, "scopes": scopes, "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
	}, &out); e != nil {
		return nil, e
	}
	link, e := url.Parse(out.Link)
	if e != nil || len(out.Link) > 2048 || link.Scheme != "https" || !a.validQRHost(link.Host) ||
		link.User != nil || link.Opaque != "" || link.Fragment != "" || !strings.HasPrefix(link.Path, "/") || !providerID.MatchString(out.SID) ||
		ctx.Err() != nil || !a.clock().Before(started.Add(3*time.Minute)) {
		return nil, ErrScope
	}
	lease, stop := context.WithCancel(context.WithoutCancel(ctx))
	return &alipanQRPending{key: key, owner: owner, sid: out.SID, pkce: verifier, link: link.String(),
		deadline: started.Add(3 * time.Minute), ctx: lease, cancel: stop}, nil
}
func (a *alipanQRContract) validQRHost(host string) bool {
	if !a.official {
		return "https://"+host == a.qrOrigin
	}
	switch host {
	case "openapi.alipan.com", "www.alipan.com", "www.aliyundrive.com":
		return true
	default:
		return false
	}
}
func (p *alipanQRPending) erase() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancel()
	p.used, p.pkce, p.sid, p.link = true, "", "", ""
}
func (a *alipanQRContract) poll(ctx context.Context, p *alipanQRPending, owner, key string) (alipanQRStatus, error) {
	if ctx == nil || p == nil || ctx.Err() != nil {
		return alipanQRStatus{}, ErrScope
	}
	p.mu.Lock()
	now := a.clock()
	if p.used || p.busy || p.owner != owner || subtle.ConstantTimeCompare([]byte(p.key), []byte(key)) != 1 || !now.Before(p.deadline) {
		p.mu.Unlock()
		return alipanQRStatus{}, ErrScope
	}
	if now.Before(p.next) {
		p.mu.Unlock()
		return alipanQRStatus{State: "wait"}, nil
	}
	p.next, p.busy = now.Add(2*time.Second), true
	sid, verifier := p.sid, p.pkce
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.busy = false; p.mu.Unlock() }()
	ctx, stop := browserOperation(ctx, p.ctx)
	defer stop()
	var status struct {
		State string `json:"status"`
		Code  string `json:"authCode"`
	}
	if e := a.json(ctx, http.MethodGet, "/oauth/qrcode/"+sid+"/status", nil, &status); e != nil {
		return alipanQRStatus{}, e
	}
	switch status.State {
	case "WaitLogin", "ScanSuccess":
		if status.Code != "" {
			p.erase()
			return alipanQRStatus{}, ErrScope
		}
		return alipanQRStatus{State: status.State}, nil
	case "QRCodeExpired":
		p.erase()
		return alipanQRStatus{State: status.State}, nil
	case "LoginSuccess":
		if !providerID.MatchString(status.Code) {
			p.erase()
			return alipanQRStatus{}, ErrScope
		}
	default:
		p.erase()
		return alipanQRStatus{}, ErrScope
	}
	p.mu.Lock()
	if p.used || ctx.Err() != nil || !a.clock().Before(p.deadline) {
		p.mu.Unlock()
		return alipanQRStatus{}, ErrScope
	}
	p.used, p.pkce, p.sid, p.link = true, "", "", ""
	p.mu.Unlock()
	var token struct {
		Kind   string `json:"token_type"`
		Access string `json:"access_token"`
		TTL    int    `json:"expires_in"`
	}
	if e := a.json(ctx, http.MethodPost, "/oauth/access_token", map[string]string{
		"client_id": a.client, "grant_type": "authorization_code", "code": status.Code, "code_verifier": verifier,
	}, &token); e != nil {
		p.erase() // The once-only code may already have been consumed remotely.
		return alipanQRStatus{}, e
	}
	if token.Kind != "Bearer" || len(token.Access) > 8192 || !bearer.MatchString(token.Access) ||
		token.TTL <= 0 || token.TTL > 86400 || ctx.Err() != nil || !a.clock().Before(p.deadline) {
		p.erase()
		return alipanQRStatus{}, ErrScope
	}
	p.erase()
	maxAge := 900
	if a.official {
		maxAge = 1800
	}
	return alipanQRStatus{State: "LoginSuccess", Grant: ephemeralGoogleGrant{token: token.Access, expires: now.Add(time.Duration(min(token.TTL, maxAge)) * time.Second)}}, nil
}
