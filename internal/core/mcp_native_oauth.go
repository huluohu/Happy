package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"

	"happy.local/happy/internal/mcpcatalog"
)

type mcpPendingOAuth struct {
	Version         int    `json:"version"`
	State           string `json:"state"`
	Protocol        string `json:"protocol,omitempty"`
	Endpoint        string `json:"endpoint"`
	Root            string `json:"rootPEM"`
	Issuer          string `json:"issuer"`
	PublicClient    string `json:"publicClientId"`
	Scope           string `json:"scope"`
	Revoke          string `json:"revocationEndpoint"`
	PrivateLAN      bool   `json:"privateLan"`
	RefreshKeyFile  string `json:"refreshKeyFile"`
	AutoRefresh     bool   `json:"autoRefresh"`
	BrowserCallback string `json:"browserCallback,omitempty"`
}

type MCPOAuthPreview struct {
	Endpoint, Issuer, Scope string
}

func readPendingMCPOAuth(root *os.Root, name string) (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
	raw, err := localRead(root, name, mcpProtectedLimit)
	bad := func() (mcpPendingOAuth, *mcpcatalog.NativeOAuthProfile, [32]byte, error) {
		return mcpPendingOAuth{}, nil, [32]byte{}, fail("mcp_oauth_pending_profile_invalid")
	}
	if err != nil || raw == nil {
		return bad()
	}
	defer clear(raw)
	var cfg mcpPendingOAuth
	fields := map[string]bool{"version": true, "state": true, "protocol": true, "endpoint": true, "rootPEM": true,
		"issuer": true, "publicClientId": true, "scope": true, "revocationEndpoint": true, "privateLan": true, "refreshKeyFile": true, "autoRefresh": true, "browserCallback": true}
	if strictObject(raw, fields, &cfg) != nil {
		return bad()
	}
	profile, err := nativeMCPRegistration(cfg)
	if err != nil {
		return bad()
	}
	return cfg, profile, sha256.Sum256(raw), nil
}

func nativeMCPRegistration(cfg mcpPendingOAuth) (*mcpcatalog.NativeOAuthProfile, error) {
	bad := fail("mcp_oauth_pending_profile_invalid")
	if cfg.Version != 1 || cfg.State != "oauth_pending" || !mcpcatalog.ValidProtectedProtocol(cfg.Protocol) || cfg.AutoRefresh && cfg.RefreshKeyFile == "" {
		return nil, bad
	}
	roots, err := parsePublicCertificates([]byte(cfg.Root))
	if err != nil || len(roots) != 1 {
		return nil, bad
	}
	profile, err := mcpcatalog.NewNativeOAuthProfile(cfg.Endpoint, roots[0], cfg.PrivateLAN, cfg.Issuer, cfg.PublicClient, cfg.Scope)
	if err != nil || cfg.Revoke != "" && !profile.ValidateRevocation(cfg.Revoke) {
		return nil, bad
	}
	return profile, nil
}

func PreviewMCPOAuthInput(path string) (MCPOAuthPreview, [32]byte, error) {
	root, err := openMCPProtectedRoot(path)
	if err != nil {
		return MCPOAuthPreview{}, [32]byte{}, err
	}
	defer root.Close()
	cfg, _, digest, err := readPendingMCPOAuth(root, filepath.Base(path))
	if err != nil {
		return MCPOAuthPreview{}, [32]byte{}, err
	}
	return MCPOAuthPreview{Endpoint: cfg.Endpoint, Issuer: cfg.Issuer, Scope: cfg.Scope}, digest, nil
}

// AuthorizeMCPOAuthInput saves one new access token only after the exact
// pending profile is rechecked after OAuth consent. The original file
// remains pending for rejected or uncertain exchanges, with no token replay.
func AuthorizeMCPOAuthInput(ctx context.Context, path string, approved [32]byte, present func(string) error) error {
	if ctx == nil || ctx.Err() != nil || approved == ([32]byte{}) {
		return fail("mcp_protected_changed")
	}
	root, err := openMCPProtectedRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := lockMCPProtectedRoot(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := filepath.Base(path)
	cfg, profile, digest, err := readPendingMCPOAuth(root, name)
	if err != nil || digest != approved {
		return fail("mcp_protected_changed")
	}
	var key []byte
	stillApproved := func() error {
		raw, e := localRead(root, name, mcpProtectedLimit)
		defer clear(raw)
		if e != nil || raw == nil || sha256.Sum256(raw) != approved || ctx.Err() != nil ||
			key != nil && !mcpRefreshKeyUnchanged(path, cfg.RefreshKeyFile, key) {
			return fail("mcp_protected_changed")
		}
		return nil
	}
	authorize := profile.Authorize
	if cfg.RefreshKeyFile != "" {
		key, err = loadMCPRefreshKey(path, cfg.RefreshKeyFile)
		if err != nil {
			return err
		}
		defer clear(key)
		authorize = profile.AuthorizeRotating
	}
	token, err := authorize(ctx, present, stillApproved)
	if err != nil {
		return err
	}
	connected := mcpProtectedInput{Version: 1, State: "connected", Protocol: cfg.Protocol, Address: cfg.Endpoint, Root: cfg.Root, Token: token.Bearer(),
		Revoke: cfg.Revoke, PrivateLAN: cfg.PrivateLAN, AccessExpiresAt: token.ExpiresAt().Unix(), AutoRefresh: cfg.AutoRefresh}
	if cfg.Revoke != "" {
		connected.PublicClient = cfg.PublicClient
	}
	if key != nil {
		if !mcpRefreshKeyUnchanged(path, cfg.RefreshKeyFile, key) {
			return fail("mcp_oauth_refresh_key_changed")
		}
		refresh, endpoint := token.RotatingRefresh()
		plan := mcpSealedRefresh{Version: 1, Issuer: cfg.Issuer, Client: cfg.PublicClient, Scope: cfg.Scope,
			TokenEndpoint: endpoint, KeyFile: cfg.RefreshKeyFile}
		connected.OAuthRefresh, err = sealMCPRefresh(key, connected, plan, refresh)
		if err != nil {
			return err
		}
	}
	body, err := json.Marshal(connected)
	if err != nil || len(body) > mcpProtectedLimit {
		return fail("mcp_protected_oauth_write")
	}
	defer clear(body)
	return replaceMCPProtectedInput(ctx, root, dir, name, approved, body, "oauth")
}
