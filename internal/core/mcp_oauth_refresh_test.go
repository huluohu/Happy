package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

func TestOAuthSealedRefreshBindsCredentialRoleIssuerAndResource(t *testing.T) {
	key := sha256.Sum256([]byte("owned separate encryption key"))
	other := sha256.Sum256([]byte("unrelated key"))
	const token = "owned-refresh-fixture-value"
	config := mcpProtectedInput{Version: 1, State: "connected", Address: "https://127.0.0.1:18443/mcp",
		Root: "owner-pinned-fixture-root", Token: "owned-access-fixture-value", AccessExpiresAt: 1800000000}
	p := mcpSealedRefresh{Version: 1, Issuer: "https://127.0.0.1:18443", Scope: "tools:read", Client: "owned-client",
		TokenEndpoint: "https://127.0.0.1:18443/token", KeyFile: "/owner/separate/master.json"}
	wrapped, e := sealMCPRefresh(key[:], config, p, token)
	if e != nil || bytes.Contains(wrapped, []byte(token)) {
		t.Fatal("refresh grant not sealed")
	}
	second, e := sealMCPRefresh(key[:], config, p, token)
	if e != nil || bytes.Equal(second, wrapped) {
		t.Fatal("sealing must use a fresh nonce")
	}
	p, e = parseMCPSealedRefresh(wrapped)
	if e != nil {
		t.Fatal(e)
	}
	read, e := readMCPRefresh(key[:], config, p)
	defer clear(read)
	if e != nil || !bytes.Equal(read, []byte(token)) {
		t.Fatal("unchanged authorized record not recovered", e)
	}
	if _, e = readMCPRefresh(other[:], config, p); e == nil {
		t.Fatal("unrelated local secret opened the grant")
	}
	for _, change := range []func(*mcpProtectedInput, *mcpSealedRefresh){
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.Address += "/somewhere" },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.Root += "remapped" },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.Token += "replaced" },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.AccessExpiresAt++ },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.PrivateLAN = true },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.Protocol = "2025-11-25" },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.AutoRefresh = true },
		func(c *mcpProtectedInput, _ *mcpSealedRefresh) { c.Revoke = "https://127.0.0.1:18443/other" },
		func(_ *mcpProtectedInput, p *mcpSealedRefresh) { p.TokenEndpoint += "/somewhere" },
		func(_ *mcpProtectedInput, p *mcpSealedRefresh) { p.Issuer += "/changed" },
		func(_ *mcpProtectedInput, p *mcpSealedRefresh) { p.Scope = "tools:write" },
		func(_ *mcpProtectedInput, p *mcpSealedRefresh) { p.Client = "another-public-client" },
		func(_ *mcpProtectedInput, p *mcpSealedRefresh) { p.KeyFile += ".backup" },
	} {
		configCopy, planCopy := config, p
		change(&configCopy, &planCopy)
		if _, e = readMCPRefresh(key[:], configCopy, planCopy); e == nil {
			t.Fatal("edited grant bypassed cryptographic binding")
		}
	}
}

func TestOAuthPreexistingManualGrantRemainsCompatible(t *testing.T) {
	key := sha256.Sum256([]byte("legacy-manual-owner-wrap-key"))
	const plain = "owned-manual-refresh-credential"
	cfg := mcpProtectedInput{Address: "https://127.0.0.1:18443/mcp", Root: "old-tls-pem",
		Token: "old-owned-access-token", AccessExpiresAt: 1800000000}
	plan := mcpSealedRefresh{Version: 1, Issuer: "https://127.0.0.1:18443", Client: "owner-client",
		Scope: "tools:read", TokenEndpoint: "https://127.0.0.1:18443/token", KeyFile: "/owner/key.json"}
	// Field set and order used by the existing manual-only v1 record.
	legacyAAD, e := json.Marshal(struct {
		Domain, Resource                     string
		RootHash, AccessHash                 [32]byte
		AccessExpiry                         int64
		PrivateLAN                           bool
		RevocationEndpoint, RevocationClient string
		Plan                                 mcpSealedRefresh
	}{"happy-mcp-rotating-refresh-v1", cfg.Address, sha256.Sum256([]byte(cfg.Root)),
		sha256.Sum256([]byte(cfg.Token)), cfg.AccessExpiresAt, cfg.PrivateLAN, cfg.Revoke, cfg.PublicClient, plan})
	if e != nil {
		t.Fatal(e)
	}
	box, e := mcpRefreshCipher(key[:])
	if e != nil {
		t.Fatal(e)
	}
	plan.Sealed = box.Seal(nil, nil, []byte(plain), legacyAAD)
	got, e := readMCPRefresh(key[:], cfg, plan)
	defer clear(got)
	if e != nil || !bytes.Equal(got, []byte(plain)) {
		t.Fatal("preexisting grant not readable", e)
	}
	cfg.AutoRefresh = true
	if _, e = readMCPRefresh(key[:], cfg, plan); e == nil {
		t.Fatal("old grant unexpectedly enabled auto refresh")
	}
}
