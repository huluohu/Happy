package core

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"happy.local/happy/internal/mcpcatalog"
)

type ExternalMCPBrowserOAuth struct {
	attempt  *mcpcatalog.BrowserOAuthAttempt
	profile  *ExternalMCPProfile
	digest   [32]byte
	redirect string
}

// This non-secret registration lives only inside the owner-private input.
type mcpBrowserRegistration struct {
	Issuer   string `json:"issuer"`
	Client   string `json:"publicClientId"`
	Scope    string `json:"scope"`
	Callback string `json:"browserCallback"`
}

func browserMCPRegistration(s mcpProtectedInput) (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, error) {
	var f mcpBrowserRegistration
	if strictObject(s.BrowserRegistration, map[string]bool{"issuer": true, "publicClientId": true, "scope": true, "browserCallback": true}, &f) != nil ||
		s.AccessExpiresAt <= 0 || s.Protocol == "" || s.PrivateIP != "" || s.RequireHappyApproval || s.AutoRefresh || len(s.OAuthRefresh) != 0 ||
		(s.Revoke != "" && s.PublicClient != f.Client) || !mcpcatalog.ValidBrowserOAuthRedirect(f.Callback) ||
		s.Token == "" || strings.Contains(f.Issuer+f.Client+f.Scope+f.Callback, s.Token) {
		return mcpPendingOAuth{}, nil, fail("mcp_external_oauth_configuration")
	}
	cfg := mcpPendingOAuth{Version: 1, State: "oauth_pending", Protocol: s.Protocol, Endpoint: s.Address, Root: s.Root, PrivateLAN: s.PrivateLAN,
		Issuer: f.Issuer, PublicClient: f.Client, Scope: f.Scope, Revoke: s.Revoke, BrowserCallback: f.Callback}
	profile, err := nativeMCPRegistration(cfg)
	return cfg, profile, err
}

func (p *ExternalMCPProfile) readBrowserOAuth(root *os.Root) (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
	cfg, profile, digest, e := readPendingMCPOAuth(root, filepath.Base(p.path))
	bad := func() (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
		return mcpPendingOAuth{}, nil, [32]byte{}, fail("mcp_external_oauth_configuration")
	}
	if e != nil {
		snapshot, current, err := loadMCPProtected(root, filepath.Base(p.path))
		if err != nil || !snapshot.accessExpired(time.Now()) || !p.approvedAuthority(snapshot.catalog) {
			return bad()
		}
		cfg, profile, e = browserMCPRegistration(snapshot.config)
		digest = current
	}
	if e != nil || cfg.Protocol == "" || cfg.RefreshKeyFile != "" || cfg.AutoRefresh || !mcpcatalog.ValidBrowserOAuthRedirect(cfg.BrowserCallback) {
		return bad()
	}
	u, e := url.Parse(cfg.Endpoint)
	if e != nil {
		return bad()
	}
	_, port, e := net.SplitHostPort(u.Host)
	if e != nil || port == p.excludedPort {
		return bad()
	}
	return cfg, profile, digest, nil
}

func (p *ExternalMCPProfile) reviewBrowserOAuth(root *os.Root) (mcpPendingOAuth, [32]byte, error) {
	cfg, _, digest, e := p.readBrowserOAuth(root)
	return cfg, digest, e
}

// BeginBrowserOAuth is only available for a pre-registered exact management
// callback, either for initial enrollment or for expired browser authorization.
func (p *ExternalMCPProfile) BeginBrowserOAuth(ctx context.Context, approved [32]byte, redirect string) (*ExternalMCPBrowserOAuth, string, error) {
	root, e := openMCPProtectedRoot(p.path)
	if e != nil {
		return nil, "", e
	}
	defer root.Close()
	cfg, profile, digest, e := p.readBrowserOAuth(root)
	if e != nil || digest != approved || cfg.BrowserCallback != redirect {
		return nil, "", fail("mcp_protected_changed")
	}
	attempt, link, e := profile.BeginBrowser(ctx, redirect)
	if e != nil {
		return nil, "", e
	}
	return &ExternalMCPBrowserOAuth{attempt: attempt, profile: p, digest: approved, redirect: redirect}, link, nil
}
func (a *ExternalMCPBrowserOAuth) StageCallback(raw string) error {
	return a.attempt.StageCallback(raw)
}
func (a *ExternalMCPBrowserOAuth) Status() string { return a.attempt.Status() }

func (a *ExternalMCPBrowserOAuth) Finish(ctx context.Context, allowed func() bool) error {
	if allowed == nil || !allowed() {
		return fail("mcp_protected_changed")
	}
	root, e := openMCPProtectedRoot(a.profile.path)
	if e != nil {
		return e
	}
	defer root.Close()
	dir, e := lockMCPProtectedRoot(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	cfg, digest, e := a.profile.reviewBrowserOAuth(root)
	if e != nil || digest != a.digest || cfg.BrowserCallback != a.redirect {
		return fail("mcp_protected_changed")
	}
	stillApproved := func() error {
		_, current, err := a.profile.reviewBrowserOAuth(root)
		if err != nil || current != a.digest || !allowed() {
			return fail("mcp_protected_changed")
		}
		return nil
	}
	token, e := a.attempt.Finish(ctx, stillApproved)
	if e != nil {
		return e
	}
	if e = stillApproved(); e != nil {
		return e
	}
	if len(a.profile.approvedTool) > 0 && strings.Contains(a.profile.approvedTool, token.Bearer()) {
		return fail("mcp_external_oauth_configuration")
	}
	next := mcpProtectedInput{Version: 1, State: "connected", Protocol: cfg.Protocol, Address: cfg.Endpoint, Root: cfg.Root, Token: token.Bearer(),
		Revoke: cfg.Revoke, PrivateLAN: cfg.PrivateLAN, AccessExpiresAt: token.ExpiresAt().Unix()}
	if cfg.Revoke != "" {
		next.PublicClient = cfg.PublicClient
	}
	next.BrowserRegistration, e = json.Marshal(mcpBrowserRegistration{Issuer: cfg.Issuer, Client: cfg.PublicClient, Scope: cfg.Scope, Callback: cfg.BrowserCallback})
	if e != nil {
		return e
	}
	if _, _, e = browserMCPRegistration(next); e != nil || next.AccessExpiresAt <= time.Now().Unix() {
		return fail("mcp_external_oauth_configuration")
	}
	body, e := json.Marshal(next)
	if e != nil || len(body) > mcpProtectedLimit {
		return fail("mcp_protected_oauth_write")
	}
	defer clear(body)
	return replaceMCPProtectedInput(ctx, root, dir, filepath.Base(a.profile.path), a.digest, body, "oauth")
}
