package core

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"happy.local/happy/internal/mcpcatalog"
)

type ExternalMCPBrowserOAuth struct {
	attempt  *mcpcatalog.BrowserOAuthAttempt
	profile  *ExternalMCPProfile
	digest   [32]byte
	redirect string
}

func (p *ExternalMCPProfile) readBrowserOAuth(root *os.Root) (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
	cfg, profile, digest, e := readPendingMCPOAuth(root, filepath.Base(p.path))
	bad := func() (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
		return mcpPendingOAuth{}, nil, [32]byte{}, fail("mcp_external_oauth_configuration")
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
// callback named by the no-credential pending profile.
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
	body, e := json.Marshal(next)
	if e != nil || len(body) > mcpProtectedLimit {
		return fail("mcp_protected_oauth_write")
	}
	defer clear(body)
	return replaceMCPProtectedInput(ctx, root, dir, filepath.Base(a.profile.path), a.digest, body, "oauth")
}
