package mcpcatalog

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	ErrOAuthProfile  = errors.New("mcp_oauth_profile_invalid")
	errOAuthMetadata = errors.New("mcp_oauth_metadata_rejected")
	errOAuthCallback = errors.New("mcp_oauth_callback_rejected")
	errOAuthExchange = errors.New("mcp_oauth_exchange_unconfirmed")
	oauthScope       = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,120}$`)
	oauthCode        = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,8}$`)
)

const oauthCallbackPath = "/oauth/callback"

type NativeOAuthProfile struct {
	authority               *ProtectedCatalog
	issuer, clientID, scope string
}

type OAuthAccess struct {
	bearer                 string
	expiresAt              time.Time
	refresh, tokenEndpoint string
}

func (a OAuthAccess) Bearer() string       { return a.bearer }
func (a OAuthAccess) ExpiresAt() time.Time { return a.expiresAt }

// RotatingRefresh is populated only after a separately enabled request.
func (a OAuthAccess) RotatingRefresh() (token, endpoint string) { return a.refresh, a.tokenEndpoint }
func (OAuthAccess) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private MCP OAuth access]")
}
func (OAuthAccess) MarshalJSON() ([]byte, error) { return []byte(`"[private MCP OAuth access]"`), nil }

func NewNativeOAuthProfile(resource string, root *x509.Certificate, privateLAN bool, issuer, clientID, scope string) (*NativeOAuthProfile, error) {
	p, err := newProtectedAuthority(resource, root, privateLAN)
	if err != nil || issuer != "https://"+p.authority || !publicClient.MatchString(clientID) || !oauthScope.MatchString(scope) {
		return nil, ErrOAuthProfile
	}
	return &NativeOAuthProfile{authority: p, issuer: issuer, clientID: clientID, scope: scope}, nil
}

// ValidateRevocation confirms an optional RFC7009 same-authority endpoint
// without disclosing or obtaining a credential.
func (p *NativeOAuthProfile) ValidateRevocation(endpoint string) bool {
	return p != nil && p.authority != nil && p.authority.ValidateRevocation(endpoint, p.clientID)
}

type nativeOAuthMetadata struct {
	authorize, token string
	requireIssuer    bool
	refreshSupported bool
}

func (p *NativeOAuthProfile) admittedOAuthEndpoint(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.String() == raw && u.Scheme == "https" && u.Host == p.authority.authority &&
		u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.RawPath == "" && u.Opaque == "" && u.Fragment == "" &&
		revocationPath.MatchString(u.Path) && path.Clean(u.Path) == u.Path && !strings.Contains(u.Path, "//") &&
		raw != p.authority.endpoint && u.Path != "/.well-known/oauth-authorization-server"
}

// Read approved OAuth metadata or a token result without following redirects.
// Reject ambiguous casing and duplicates at the field boundary.
func oauthJSONObject(tr http.RoundTripper, req *http.Request, cap int64) (map[string]json.RawMessage, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	typ, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" || res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "" {
		return nil, errOAuthMetadata
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, cap+1))
	if e != nil || int64(len(raw)) > cap {
		return nil, errOAuthMetadata
	}
	defer clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	top, e := d.Token()
	if e != nil || top != json.Delim('{') {
		return nil, errOAuthMetadata
	}
	seen, out := map[string]bool{}, map[string]json.RawMessage{}
	for d.More() {
		t, e := d.Token()
		key, ok := t.(string)
		normalized := strings.ToLower(key)
		if e != nil || !ok || seen[normalized] || len(out) >= 64 {
			return nil, errOAuthMetadata
		}
		seen[normalized] = true
		var field json.RawMessage
		if d.Decode(&field) != nil {
			return nil, errOAuthMetadata
		}
		out[key] = field
	}
	last, e := d.Token()
	var extra any
	if e != nil || last != json.Delim('}') || d.Decode(&extra) != io.EOF {
		return nil, errOAuthMetadata
	}
	return out, nil
}

func (p *NativeOAuthProfile) readMetadata(ctx context.Context, tr http.RoundTripper) (nativeOAuthMetadata, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, p.issuer+"/.well-known/oauth-authorization-server", nil)
	if e != nil {
		return nativeOAuthMetadata{}, errOAuthMetadata
	}
	m, e := oauthJSONObject(tr, r, 32<<10)
	if e != nil {
		return nativeOAuthMetadata{}, errOAuthMetadata
	}
	var issuer string
	var result nativeOAuthMetadata
	if json.Unmarshal(m["issuer"], &issuer) != nil || issuer != p.issuer ||
		json.Unmarshal(m["authorization_endpoint"], &result.authorize) != nil || !p.admittedOAuthEndpoint(result.authorize) ||
		json.Unmarshal(m["token_endpoint"], &result.token) != nil || !p.admittedOAuthEndpoint(result.token) ||
		result.authorize == result.token {
		return nativeOAuthMetadata{}, errOAuthMetadata
	}
	for key, want := range map[string]string{"response_types_supported": "code", "code_challenge_methods_supported": "S256", "token_endpoint_auth_methods_supported": "none", "grant_types_supported": "authorization_code"} {
		raw := m[key]
		if key == "grant_types_supported" && raw == nil {
			continue
		}
		var values []string
		if json.Unmarshal(raw, &values) != nil || len(values) > 32 || !slices.Contains(values, want) {
			return nativeOAuthMetadata{}, errOAuthMetadata
		}
		if key == "grant_types_supported" {
			result.refreshSupported = slices.Contains(values, "refresh_token")
		}
	}
	if raw := m["authorization_response_iss_parameter_supported"]; raw != nil {
		if !(bytes.Equal(raw, []byte("true")) || bytes.Equal(raw, []byte("false"))) || json.Unmarshal(raw, &result.requireIssuer) != nil {
			return nativeOAuthMetadata{}, errOAuthMetadata
		}
	}
	return result, nil
}

type nativeOAuthAttempt struct {
	issuer, state, verifier string
	requireIssuer           bool
}

func oauthRandom() (string, error) {
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", e
	}
	defer clear(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

type oauthCallbackOutcome struct {
	code string
	err  error
}

func (a nativeOAuthAttempt) callback(expectedHost string, out chan<- oauthCallbackOutcome) http.Handler {
	var consumed atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		peer, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || peer != "127.0.0.1" || r.Host != expectedHost || r.Method != "GET" || r.URL.Path != oauthCallbackPath ||
			r.URL.RawPath != "" || len(r.URL.RawQuery) > 8192 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.WriteHeader(403)
			return
		}
		v, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || len(v["state"]) != 1 || subtle.ConstantTimeCompare([]byte(v.Get("state")), []byte(a.state)) != 1 {
			w.WriteHeader(403)
			return
		}
		if !consumed.CompareAndSwap(false, true) {
			w.WriteHeader(409)
			return
		}
		deliver := func(status int, text string) bool {
			w.Header().Set("Content-Length", strconv.Itoa(len(text)))
			w.WriteHeader(status)
			n, err := io.WriteString(w, text)
			return err == nil && n == len(text) && http.NewResponseController(w).Flush() == nil
		}
		reject := func() {
			deliver(400, "This authorization response was rejected. Return to Happy.")
			out <- oauthCallbackOutcome{err: errOAuthCallback}
		}
		if iss, found := v["iss"]; (found && (len(iss) != 1 || iss[0] != a.issuer)) || (!found && a.requireIssuer) {
			reject()
			return
		}
		for k, val := range v {
			if len(val) != 1 || (k != "state" && k != "iss" && k != "code") {
				reject()
				return
			}
		}
		code := v.Get("code")
		if len(code) < 1 || len(code) > 2048 || !oauthCode.MatchString(code) {
			reject()
			return
		}
		if !deliver(200, "Response received. Return to Happy to see whether the connection was saved.") {
			out <- oauthCallbackOutcome{err: errOAuthCallback}
			return
		}
		out <- oauthCallbackOutcome{code: code}
	})
}

// Authorize is a one-shot native public-client flow. present displays the
// link to the explicitly approving person, and stillApproved rechecks local
// snapshot authorization immediately before the single token request.
func (p *NativeOAuthProfile) Authorize(ctx context.Context, present func(string) error, stillApproved func() error) (OAuthAccess, error) {
	return p.authorize(ctx, present, stillApproved, false)
}

// AuthorizeRotating requires explicit refresh-token support and only returns
// a refresh grant to the native caller responsible for sealed local storage.
func (p *NativeOAuthProfile) AuthorizeRotating(ctx context.Context, present func(string) error, stillApproved func() error) (OAuthAccess, error) {
	return p.authorize(ctx, present, stillApproved, true)
}

func (p *NativeOAuthProfile) authorize(ctx context.Context, present func(string) error, stillApproved func() error, rotate bool) (OAuthAccess, error) {
	if p == nil || p.authority == nil || ctx == nil || ctx.Err() != nil || present == nil || stillApproved == nil {
		return OAuthAccess{}, ErrOAuthProfile
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, closeTransport := p.authority.makeClient()
	defer closeTransport()
	metadata, e := p.readMetadata(ctx, client.Transport)
	if e != nil || rotate && !metadata.refreshSupported {
		return OAuthAccess{}, errOAuthMetadata
	}
	state, e := oauthRandom()
	if e != nil {
		return OAuthAccess{}, errOAuthCallback
	}
	verifier, e := oauthRandom()
	if e != nil {
		return OAuthAccess{}, errOAuthCallback
	}
	attempt := nativeOAuthAttempt{issuer: p.issuer, state: state, verifier: verifier, requireIssuer: metadata.requireIssuer}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return OAuthAccess{}, errOAuthCallback
	}
	defer ln.Close()
	host := ln.Addr().String()
	redirect := "http://" + host + oauthCallbackPath
	results := make(chan oauthCallbackOutcome, 1)
	server := &http.Server{Handler: attempt.callback(host, results), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	defer server.Close()
	dead := make(chan error, 1)
	go func() { dead <- server.Serve(ln) }()
	challenge := sha256.Sum256([]byte(attempt.verifier))
	query := url.Values{"response_type": {"code"}, "client_id": {p.clientID}, "redirect_uri": {redirect}, "resource": {p.authority.endpoint},
		"scope": {p.scope}, "state": {attempt.state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	if e := present(metadata.authorize + "?" + query.Encode()); e != nil {
		return OAuthAccess{}, errOAuthCallback
	}
	select {
	case completed := <-results:
		if completed.err != nil || ctx.Err() != nil || stillApproved() != nil {
			return OAuthAccess{}, errOAuthCallback
		}
		return p.exchange(ctx, client.Transport, metadata.token, redirect, attempt.verifier, completed.code, rotate)
	case <-ctx.Done():
		return OAuthAccess{}, errOAuthCallback
	case <-dead:
		return OAuthAccess{}, errOAuthCallback
	}
}

func (p *NativeOAuthProfile) exchange(ctx context.Context, tr http.RoundTripper, endpoint, redirect, verifier, code string, rotate bool) (OAuthAccess, error) {
	fields := url.Values{"grant_type": {"authorization_code"}, "client_id": {p.clientID}, "redirect_uri": {redirect},
		"resource": {p.authority.endpoint}, "code_verifier": {verifier}, "code": {code}}
	return p.requestAccess(ctx, tr, endpoint, fields, rotate, "")
}

func (p *NativeOAuthProfile) ValidateRefreshEndpoint(endpoint string) bool {
	return p != nil && p.authority != nil && p.admittedOAuthEndpoint(endpoint)
}

// RefreshRotating makes one explicitly approved request at the endpoint from
// this grant's validated issuer metadata. The old token is never accepted as
// a replacement. The native caller must fence the old grant before dispatch.
func (p *NativeOAuthProfile) RefreshRotating(ctx context.Context, endpoint, previous string) (OAuthAccess, error) {
	if p == nil || p.authority == nil || ctx == nil || ctx.Err() != nil ||
		!p.admittedOAuthEndpoint(endpoint) || !validProtectedBearer(previous) {
		return OAuthAccess{}, errOAuthExchange
	}
	client, close := p.authority.makeClient()
	defer close()
	fields := url.Values{"grant_type": {"refresh_token"}, "client_id": {p.clientID},
		"resource": {p.authority.endpoint}, "scope": {p.scope}, "refresh_token": {previous}}
	return p.requestAccess(ctx, client.Transport, endpoint, fields, true, previous)
}

func (p *NativeOAuthProfile) requestAccess(ctx context.Context, tr http.RoundTripper, endpoint string, fields url.Values, rotate bool, previous string) (OAuthAccess, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sent := time.Now()
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(fields.Encode()))
	if e != nil {
		return OAuthAccess{}, errOAuthExchange
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	m, e := oauthJSONObject(tr, r, 32<<10)
	if e != nil || ctx.Err() != nil {
		return OAuthAccess{}, errOAuthExchange
	}
	var bearer, kind, scope, nextRefresh string
	var expires int
	if json.Unmarshal(m["access_token"], &bearer) != nil || !validProtectedBearer(bearer) ||
		json.Unmarshal(m["token_type"], &kind) != nil || !strings.EqualFold(kind, "Bearer") ||
		json.Unmarshal(m["expires_in"], &expires) != nil || expires < 1 || expires > 86400 {
		return OAuthAccess{}, errOAuthExchange
	}
	if raw := m["scope"]; raw != nil && (json.Unmarshal(raw, &scope) != nil || scope != p.scope) {
		return OAuthAccess{}, errOAuthExchange
	}
	if rotate && (json.Unmarshal(m["refresh_token"], &nextRefresh) != nil || !validProtectedBearer(nextRefresh) ||
		nextRefresh == bearer || subtle.ConstantTimeCompare([]byte(nextRefresh), []byte(previous)) == 1) {
		return OAuthAccess{}, errOAuthExchange
	}
	deadline := sent.Add(time.Duration(expires) * time.Second)
	if !time.Now().Before(deadline) {
		return OAuthAccess{}, errOAuthExchange
	}
	return OAuthAccess{bearer: bearer, expiresAt: deadline, refresh: nextRefresh, tokenEndpoint: endpoint}, nil
}
