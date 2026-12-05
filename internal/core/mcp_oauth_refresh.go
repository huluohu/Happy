package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"

	"happy.local/happy/internal/mcpcatalog"
)

const mcpOAuthRefreshUnconfirmed = `{"state":"oauth_refresh_unconfirmed","version":1}`

type mcpSealedRefresh struct {
	Version       int    `json:"version"`
	Issuer        string `json:"issuer"`
	Client        string `json:"clientId"`
	Scope         string `json:"scope"`
	TokenEndpoint string `json:"tokenEndpoint"`
	KeyFile       string `json:"keyFile"`
	Sealed        []byte `json:"sealed"`
}

func parseMCPSealedRefresh(raw []byte) (mcpSealedRefresh, error) {
	var p mcpSealedRefresh
	fields := map[string]bool{"version": true, "issuer": true, "clientId": true, "scope": true, "tokenEndpoint": true, "keyFile": true, "sealed": true}
	if strictObject(raw, fields, &p) != nil || p.Version != 1 || p.Issuer == "" || p.Client == "" || p.Scope == "" ||
		p.TokenEndpoint == "" || p.KeyFile == "" || len(p.Sealed) < 44 || len(p.Sealed) > 4140 {
		return mcpSealedRefresh{}, fail("mcp_oauth_refresh_configuration")
	}
	return p, nil
}

func loadMCPRefreshKey(connection, path string) ([]byte, error) {
	bad := func() ([]byte, error) { return nil, fail("mcp_oauth_refresh_key_unavailable") }
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || filepath.Dir(path) == filepath.Dir(connection) {
		return bad()
	}
	raw, e := readLocalPrivateInput(path, 512)
	if e != nil {
		return bad()
	}
	defer clear(raw)
	var cfg struct {
		Version int    `json:"version"`
		Key     string `json:"key"`
	}
	if strictObject(raw, map[string]bool{"version": true, "key": true}, &cfg) != nil || cfg.Version != 1 {
		return bad()
	}
	key, e := base64.RawStdEncoding.Strict().DecodeString(cfg.Key)
	if e != nil || len(key) != 32 || base64.RawStdEncoding.EncodeToString(key) != cfg.Key {
		clear(key)
		return bad()
	}
	return key, nil
}

func mcpRefreshKeyUnchanged(connection, path string, key []byte) bool {
	current, e := loadMCPRefreshKey(connection, path)
	defer clear(current)
	return e == nil && subtle.ConstantTimeCompare(key, current) == 1
}

func mcpRefreshAAD(cfg mcpProtectedInput, plan mcpSealedRefresh) []byte {
	meta := struct {
		Domain                               string
		Resource                             string
		RootHash, AccessHash                 [32]byte
		AccessExpiry                         int64
		PrivateLAN                           bool
		RevocationEndpoint, RevocationClient string
		Plan                                 mcpSealedRefresh
		AutoRefresh                          bool   `json:",omitempty"`
		Protocol                             string `json:",omitempty"`
	}{"happy-mcp-rotating-refresh-v1", cfg.Address, sha256.Sum256([]byte(cfg.Root)),
		sha256.Sum256([]byte(cfg.Token)), cfg.AccessExpiresAt, cfg.PrivateLAN, cfg.Revoke, cfg.PublicClient, plan, cfg.AutoRefresh, cfg.Protocol}
	meta.Plan.Sealed = nil
	out, _ := json.Marshal(meta)
	return out
}

func mcpRefreshCipher(key []byte) (cipher.AEAD, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealMCPRefresh(key []byte, config mcpProtectedInput, plan mcpSealedRefresh, token string) ([]byte, error) {
	if len(key) != 32 || len(token) < 16 || len(token) > 4096 {
		return nil, fail("mcp_oauth_refresh_configuration")
	}
	aead, e := mcpRefreshCipher(key)
	if e != nil {
		return nil, fail("mcp_oauth_refresh_configuration")
	}
	raw := []byte(token)
	defer clear(raw)
	plan.Sealed = aead.Seal(nil, nil, raw, mcpRefreshAAD(config, plan))
	return json.Marshal(plan)
}

func readMCPRefresh(key []byte, config mcpProtectedInput, plan mcpSealedRefresh) ([]byte, error) {
	aead, e := mcpRefreshCipher(key)
	if e != nil {
		return nil, fail("mcp_oauth_refresh_configuration")
	}
	raw, e := aead.Open(nil, nil, plan.Sealed, mcpRefreshAAD(config, plan))
	if e != nil || len(raw) < 16 || len(raw) > 4096 {
		clear(raw)
		return nil, fail("mcp_oauth_refresh_configuration")
	}
	return raw, nil
}

func PreviewMCPRefreshInput(path string) (MCPOAuthPreview, [32]byte, error) {
	root, e := openMCPProtectedRoot(path)
	if e != nil {
		return MCPOAuthPreview{}, [32]byte{}, e
	}
	defer root.Close()
	value, digest, e := loadMCPProtected(root, filepath.Base(path))
	if e != nil {
		return MCPOAuthPreview{}, [32]byte{}, e
	}
	if len(value.config.OAuthRefresh) == 0 {
		return MCPOAuthPreview{}, [32]byte{}, fail("mcp_oauth_refresh_not_configured")
	}
	plan, e := parseMCPSealedRefresh(value.config.OAuthRefresh)
	if e != nil {
		return MCPOAuthPreview{}, [32]byte{}, e
	}
	return MCPOAuthPreview{Endpoint: value.config.Address, Issuer: plan.Issuer, Scope: plan.Scope}, digest, nil
}

// RefreshMCPOAuthInput atomically fences the saved credentials before the
// single approved refresh request. No receipt means the file remains fenced.
// This prevents repeating a potentially consumed rotating refresh token.
func RefreshMCPOAuthInput(ctx context.Context, path string, approved [32]byte) error {
	return withMCPProtectedInput(ctx, path, approved, func(root *os.Root, dir *os.File, value *mcpProtectedSnapshot) error {
		_, e := refreshMCPProtectedLocked(ctx, path, root, dir, approved, value.config)
		return e
	})
}

func refreshMCPProtectedLocked(ctx context.Context, path string, root *os.Root, dir *os.File, approved [32]byte, cfg mcpProtectedInput) ([32]byte, error) {
	if len(cfg.OAuthRefresh) == 0 {
		return [32]byte{}, fail("mcp_oauth_refresh_not_configured")
	}
	plan, e := parseMCPSealedRefresh(cfg.OAuthRefresh)
	if e != nil {
		return [32]byte{}, e
	}
	roots, e := parsePublicCertificates([]byte(cfg.Root))
	if e != nil || len(roots) != 1 {
		return [32]byte{}, fail("mcp_oauth_refresh_configuration")
	}
	profile, e := mcpcatalog.NewNativeOAuthProfile(cfg.Address, roots[0], cfg.PrivateLAN, plan.Issuer, plan.Client, plan.Scope)
	if e != nil || !profile.ValidateRefreshEndpoint(plan.TokenEndpoint) {
		return [32]byte{}, fail("mcp_oauth_refresh_configuration")
	}
	key, e := loadMCPRefreshKey(path, plan.KeyFile)
	if e != nil {
		return [32]byte{}, e
	}
	defer clear(key)
	previous, e := readMCPRefresh(key, cfg, plan)
	if e != nil {
		return [32]byte{}, e
	}
	defer clear(previous)
	name := filepath.Base(path)
	barrier := []byte(mcpOAuthRefreshUnconfirmed)
	if e = replaceMCPProtectedInput(ctx, root, dir, name, approved, barrier, "refresh_barrier"); e != nil {
		return [32]byte{}, e
	}
	issued, e := profile.RefreshRotating(ctx, plan.TokenEndpoint, string(previous))
	if e != nil || !mcpRefreshKeyUnchanged(path, plan.KeyFile, key) {
		return [32]byte{}, fail("mcp_oauth_refresh_unconfirmed")
	}
	next, endpoint := issued.RotatingRefresh()
	if endpoint != plan.TokenEndpoint || issued.Bearer() == cfg.Token {
		return [32]byte{}, fail("mcp_oauth_refresh_unconfirmed")
	}
	cfg.Token, cfg.AccessExpiresAt = issued.Bearer(), issued.ExpiresAt().Unix()
	cfg.OAuthRefresh, e = sealMCPRefresh(key, cfg, plan, next)
	if e != nil {
		return [32]byte{}, fail("mcp_oauth_refresh_unconfirmed")
	}
	body, e := json.Marshal(cfg)
	if e != nil || len(body) > mcpProtectedLimit {
		return [32]byte{}, fail("mcp_oauth_refresh_unconfirmed")
	}
	defer clear(body)
	if err := replaceMCPProtectedInput(ctx, root, dir, name, sha256.Sum256(barrier), body, "refresh_publish"); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(body), nil
}
