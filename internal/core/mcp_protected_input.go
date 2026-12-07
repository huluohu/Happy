package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"happy.local/happy/internal/mcpcatalog"
)

const mcpProtectedLimit = 48 << 10
const mcpProtectedDisconnected = `{"state":"disconnected","version":1}`

type mcpProtectedInput struct {
	Version              int             `json:"version"`
	State                string          `json:"state"`
	Protocol             string          `json:"protocol,omitempty"`
	Address              string          `json:"endpoint"`
	Root                 string          `json:"rootPEM"`
	Token                string          `json:"accessToken"`
	Revoke               string          `json:"revocationEndpoint"`
	PublicClient         string          `json:"publicClientId"`
	PrivateLAN           bool            `json:"privateLan"`
	PrivateIP            string          `json:"privateIP,omitempty"`
	AccessExpiresAt      int64           `json:"accessExpiresAt,omitempty"`
	OAuthRefresh         json.RawMessage `json:"oauthRefresh,omitempty"`
	AutoRefresh          bool            `json:"autoRefresh,omitempty"`
	BrowserRegistration  json.RawMessage `json:"browserRegistration,omitempty"`
	RequireHappyApproval bool            `json:"requireHappyApproval,omitempty"`
}

type mcpProtectedSnapshot struct {
	catalog                      *mcpcatalog.ProtectedCatalog
	revokeEndpoint, publicClient string
	expiresAt                    int64
	config                       mcpProtectedInput
}

// Web reviews never refresh credentials. Read-only status and dispatch
// share the same exact clock boundary without disclosing the timestamp.
func (s *mcpProtectedSnapshot) accessExpired(at time.Time) bool {
	return s.expiresAt != 0 && at.Unix() >= s.expiresAt
}

func openMCPProtectedRoot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fail("mcp_protected_configuration")
	}
	root, e := openLocalPrivateInputRoot(filepath.Dir(path))
	if e != nil {
		return nil, fail("mcp_protected_configuration")
	}
	return root, nil
}

func loadMCPProtected(root *os.Root, name string) (*mcpProtectedSnapshot, [32]byte, error) {
	raw, e := localRead(root, name, mcpProtectedLimit)
	if e != nil || raw == nil {
		return nil, [32]byte{}, fail("mcp_protected_configuration")
	}
	defer clear(raw)
	if bytes.Equal(raw, []byte(mcpOAuthRefreshUnconfirmed)) {
		return nil, [32]byte{}, fail("mcp_oauth_refresh_unconfirmed")
	}
	if bytes.Equal(raw, []byte(mcpProtectedDisconnected)) {
		return nil, [32]byte{}, fail("mcp_protected_disconnected")
	}
	var cfg mcpProtectedInput
	if strictObject(raw, map[string]bool{"version": true, "state": true, "protocol": true, "endpoint": true, "rootPEM": true, "accessToken": true, "revocationEndpoint": true, "publicClientId": true, "privateLan": true, "privateIP": true, "accessExpiresAt": true, "oauthRefresh": true, "autoRefresh": true, "requireHappyApproval": true, "browserRegistration": true}, &cfg) != nil ||
		cfg.Version != 1 || cfg.State != "connected" || cfg.AccessExpiresAt < 0 ||
		(cfg.RequireHappyApproval && (len(cfg.OAuthRefresh) != 0 || cfg.AutoRefresh)) ||
		cfg.AutoRefresh && (len(cfg.OAuthRefresh) == 0 || cfg.AccessExpiresAt == 0) ||
		cfg.PrivateIP != "" && (len(cfg.OAuthRefresh) != 0 || cfg.AutoRefresh) {
		return nil, [32]byte{}, fail("mcp_protected_configuration")
	}
	if len(cfg.BrowserRegistration) != 0 {
		if _, _, err := browserMCPRegistration(cfg); err != nil {
			return nil, [32]byte{}, err
		}
	}
	roots, e := parsePublicCertificates([]byte(cfg.Root))
	if e != nil || len(roots) != 1 {
		return nil, [32]byte{}, fail("mcp_protected_configuration")
	}
	catalog, e := mcpcatalog.NewPinnedProtectedCatalog(cfg.Address, roots[0], cfg.Token, cfg.PrivateLAN, cfg.PrivateIP, cfg.Protocol)
	if e != nil {
		return nil, [32]byte{}, e
	}
	if (cfg.Revoke != "" || cfg.PublicClient != "") && !catalog.ValidateRevocation(cfg.Revoke, cfg.PublicClient) {
		return nil, [32]byte{}, fail("mcp_protected_revocation_configuration")
	}
	if len(cfg.OAuthRefresh) != 0 {
		if _, e := parseMCPSealedRefresh(cfg.OAuthRefresh); e != nil {
			return nil, [32]byte{}, e
		}
	}
	return &mcpProtectedSnapshot{config: cfg, catalog: catalog, revokeEndpoint: cfg.Revoke, publicClient: cfg.PublicClient, expiresAt: cfg.AccessExpiresAt}, sha256.Sum256(raw), nil
}

// PreviewMCPProtectedInput reads no network. The digest binds interactive
// approval to the exact private snapshot without displaying the credential.
func PreviewMCPProtectedInput(path string) (string, [32]byte, error) {
	root, e := openMCPProtectedRoot(path)
	if e != nil {
		return "", [32]byte{}, e
	}
	defer root.Close()
	selection, digest, e := loadMCPProtected(root, filepath.Base(path))
	if e != nil {
		return "", [32]byte{}, e
	}
	return reviewedMCPDestination(selection.catalog.Authority(), selection.config.PrivateIP), digest, nil
}

func PreviewMCPProtectedRevocation(path string) (string, [32]byte, error) {
	root, e := openMCPProtectedRoot(path)
	if e != nil {
		return "", [32]byte{}, e
	}
	defer root.Close()
	selection, digest, e := loadMCPProtected(root, filepath.Base(path))
	if e != nil {
		return "", [32]byte{}, e
	}
	if selection.revokeEndpoint == "" {
		return "", [32]byte{}, fail("mcp_protected_revocation_not_configured")
	}
	return reviewedMCPDestination(selection.revokeEndpoint, selection.config.PrivateIP), digest, nil
}

// The optional address is separately visible in the CLI approval, not used as HTTP authority.
func reviewedMCPDestination(authority, ip string) string {
	if ip == "" {
		return authority
	}
	return authority + " [fixed private IPv4 " + ip + "]"
}

func withMCPProtectedInput(ctx context.Context, path string, approved [32]byte,
	action func(*os.Root, *os.File, *mcpProtectedSnapshot) error) error {
	if ctx == nil || ctx.Err() != nil || approved == ([32]byte{}) {
		return fail("mcp_protected_changed")
	}
	root, e := openMCPProtectedRoot(path)
	if e != nil {
		return e
	}
	defer root.Close()
	dir, e := lockMCPProtectedRoot(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	catalog, digest, e := loadMCPProtected(root, filepath.Base(path))
	if e != nil {
		return e
	}
	if digest != approved || ctx.Err() != nil {
		return fail("mcp_protected_changed")
	}
	return action(root, dir, catalog)
}

// CallMCPProtectedInput uses only an unchanged, explicitly approved snapshot.
// The directory lock prevents simultaneous native dispatch and local disconnect.
func CallMCPProtectedInput(ctx context.Context, path string, approved [32]byte, name string) (text string, err error) {
	if !mcpcatalog.ValidProtectedTool(name) {
		return "", fail("mcp_protected_invalid_tool")
	}
	err = withMCPProtectedInput(ctx, path, approved, func(root *os.Root, dir *os.File, selection *mcpProtectedSnapshot) error {
		catalog, e := availableMCPProtected(ctx, path, root, dir, approved, selection)
		if e != nil {
			return e
		}
		text, e = catalog.CallReviewed(ctx, name)
		return e
	})
	return text, err
}

// ListMCPProtectedInput performs only discovery and tool-name listing using
// the same exact confirmed native connection as CallMCPProtectedInput.
func ListMCPProtectedInput(ctx context.Context, path string, approved [32]byte) (names []string, limited bool, err error) {
	err = withMCPProtectedInput(ctx, path, approved, func(root *os.Root, dir *os.File, selection *mcpProtectedSnapshot) error {
		catalog, e := availableMCPProtected(ctx, path, root, dir, approved, selection)
		if e != nil {
			return e
		}
		names, limited, e = catalog.ListReviewedMetadata(ctx)
		return e
	})
	return names, limited, err
}

// ListMCPProtectedResourceNames never turns metadata discovery into OAuth
// refresh. A standalone approved refresh can precede a new discovery.
func ListMCPProtectedResourceNames(ctx context.Context, path string, approved [32]byte) (names []string, limited bool, err error) {
	err = withMCPProtectedInput(ctx, path, approved, func(_ *os.Root, _ *os.File, selection *mcpProtectedSnapshot) error {
		if selection.accessExpired(time.Now()) {
			return fail("mcp_protected_access_expired")
		}
		var e error
		names, limited, e = selection.catalog.ListReviewedResourceNames(ctx)
		return e
	})
	return names, limited, err
}

// ListMCPProtectedResourcePages is the native-only, separately approved
// pagination operation. Changes in private custody suppress continuation.
func ListMCPProtectedResourcePages(ctx context.Context, path string, approved [32]byte) (names []string, limited bool, err error) {
	err = withMCPProtectedInput(ctx, path, approved, func(root *os.Root, _ *os.File, selection *mcpProtectedSnapshot) error {
		if selection.accessExpired(time.Now()) {
			return fail("mcp_protected_access_expired")
		}
		check := func() bool {
			current, digest, e := loadMCPProtected(root, filepath.Base(path))
			return e == nil && digest == approved && ctx.Err() == nil && !current.accessExpired(time.Now())
		}
		var e error
		names, limited, e = selection.catalog.ListReviewedResourcePages(ctx, check)
		return e
	})
	return names, limited, err
}

func availableMCPProtected(ctx context.Context, path string, root *os.Root, dir *os.File, approved [32]byte, selection *mcpProtectedSnapshot) (*mcpcatalog.ProtectedCatalog, error) {
	if !selection.accessExpired(time.Now()) {
		return selection.catalog, nil
	}
	if !selection.config.AutoRefresh {
		return nil, fail("mcp_protected_access_expired")
	}
	next, e := refreshMCPProtectedLocked(ctx, path, root, dir, approved, selection.config)
	if e != nil {
		return nil, e
	}
	renewed, digest, e := loadMCPProtected(root, filepath.Base(path))
	if e != nil || digest != next || renewed.expiresAt == 0 || ctx.Err() != nil {
		return nil, fail("mcp_protected_changed")
	}
	if renewed.accessExpired(time.Now()) {
		return nil, fail("mcp_protected_access_expired")
	}
	// Run the separately confirmed operation exactly once. A provider
	// response cannot trigger renewal or replay after the initial dispatch.
	return renewed.catalog, nil
}

// DisconnectMCPProtectedInput atomically replaces the local credential with a
// non-callable tombstone. It never contacts the provider or claims OAuth revoke.
func DisconnectMCPProtectedInput(ctx context.Context, path string, approved [32]byte) error {
	return withMCPProtectedInput(ctx, path, approved, func(root *os.Root, dir *os.File, _ *mcpProtectedSnapshot) error {
		return disconnectMCPProtected(ctx, root, dir, filepath.Base(path), approved)
	})
}

// RevokeMCPProtectedInput must commit the local disconnect before making one
// explicitly approved provider request. Uncertainty keeps local access off.
func RevokeMCPProtectedInput(ctx context.Context, path string, approved [32]byte) error {
	return withMCPProtectedInput(ctx, path, approved, func(root *os.Root, dir *os.File, selection *mcpProtectedSnapshot) error {
		if selection.revokeEndpoint == "" {
			return fail("mcp_protected_revocation_not_configured")
		}
		if e := disconnectMCPProtected(ctx, root, dir, filepath.Base(path), approved); e != nil {
			return e
		}
		if e := selection.catalog.RequestAccessTokenRevocation(ctx, selection.revokeEndpoint, selection.publicClient); e != nil {
			return fail("mcp_provider_revocation_unconfirmed_local_disconnect_committed")
		}
		return nil
	})
}

func disconnectMCPProtected(ctx context.Context, root *os.Root, dir *os.File, name string, approved [32]byte) error {
	return replaceMCPProtectedInput(ctx, root, dir, name, approved, []byte(mcpProtectedDisconnected), "disconnect")
}

// The approved old snapshot must still be present immediately before the
// atomic replacement. The directory lease is already held by the caller.
func replaceMCPProtectedInput(ctx context.Context, root *os.Root, dir *os.File, name string, approved [32]byte, replacement []byte, operation string) error {
	temporary := ".mcp-update-" + rand.Text()
	writeErr := "mcp_protected_" + operation + "_write"
	f, e := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fail(writeErr)
	}
	defer root.Remove(temporary)
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !localPrivateFile(f, info) {
		return fail(writeErr)
	}
	n, e := f.Write(replacement)
	if e != nil || n != len(replacement) || f.Sync() != nil || f.Close() != nil {
		return fail(writeErr)
	}
	current, e := localRead(root, name, mcpProtectedLimit)
	defer clear(current)
	if e != nil || sha256.Sum256(current) != approved || ctx.Err() != nil {
		return fail("mcp_protected_changed")
	}
	if root.Rename(temporary, name) != nil {
		return fail(writeErr)
	}
	if dir.Sync() != nil {
		return fail("mcp_protected_" + operation + "_durability_unknown")
	}
	return nil
}
