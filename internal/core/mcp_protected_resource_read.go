package core

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"happy.local/happy/internal/mcpcatalog"
)

// PreviewMCPProtectedPlainText and ReadMCPProtectedPlainText are separate,
// short sessions. The private directory lock is released while the owner
// reviews the exact identifier, so a local disconnect can take effect.
func PreviewMCPProtectedPlainText(ctx context.Context, path string, digest [32]byte, name string) (string, error) {
	return mcpProtectedPlainText(ctx, path, digest, name, "", nil, nil)
}

func ReadMCPProtectedPlainText(ctx context.Context, path string, digest [32]byte, name, uri string) (string, error) {
	if uri == "" {
		return "", mcpcatalog.ErrProtectedResource
	}
	return mcpProtectedPlainText(ctx, path, digest, name, uri, nil, nil)
}

func mcpProtectedPlainText(ctx context.Context, path string, digest [32]byte, name, uri string, allow func() bool, authority func(*mcpcatalog.ProtectedCatalog) bool) (string, error) {
	if !mcpcatalog.ValidProtectedResourceName(name) {
		return "", mcpcatalog.ErrProtectedResource
	}
	var value string
	err := withMCPProtectedInput(ctx, path, digest, func(root *os.Root, _ *os.File, s *mcpProtectedSnapshot) error {
		if authority != nil && !authority(s.catalog) {
			return fail("mcp_external_configuration")
		}
		if s.accessExpired(time.Now()) {
			return fail("mcp_protected_access_expired")
		}
		approved := func() bool {
			if allow != nil && !allow() {
				return false
			}
			current, actual, err := loadMCPProtected(root, filepath.Base(path))
			return err == nil && actual == digest && ctx.Err() == nil && !current.accessExpired(time.Now())
		}
		var err error
		if uri == "" {
			value, err = s.catalog.PreviewPlainTextResource(ctx, name, approved)
		} else {
			value, err = s.catalog.ReadReviewedPlainTextResource(ctx, name, uri, approved)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return value, nil
}

// ExternalResourceText is the owner-reviewed discovery/read path on the fixed
// native profile. A browser never selects a new upstream endpoint.
func (p *ExternalMCPProfile) ExternalResourceText(ctx context.Context, digest [32]byte, name, uri string, live func() bool) (string, error) {
	if live == nil {
		return "", fail("mcp_external_not_available")
	}
	return mcpProtectedPlainText(ctx, p.path, digest, name, uri, live, p.approvedAuthority)
}
