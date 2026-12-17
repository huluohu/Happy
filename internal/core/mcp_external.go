package core

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"happy.local/happy/internal/mcpcatalog"
)

// ExternalMCPProfile is constructed at native startup from a fixed, private
// local connection file. The HTTP caller cannot select a file or a provider.
type ExternalMCPProfile struct{ path, excludedPort, approvedTool string }

type ExternalMCPConnection struct {
	State                string `json:"state"`
	RequireHappyApproval bool   `json:"-"`
	BrowserReauthorize   bool   `json:"browserReauthorize,omitempty"`
	AccessExpired        bool   `json:"accessExpired,omitempty"`
	Endpoint             string `json:"endpoint,omitempty"`
	PrivateIP            string `json:"privateIP,omitempty"`
	RevocationEndpoint   string `json:"revocationEndpoint,omitempty"`
	Tool                 string `json:"tool,omitempty"`
	ResourceNames        bool   `json:"resourceNames,omitempty"`
	Issuer               string `json:"issuer,omitempty"`
	Scope                string `json:"scope,omitempty"`
}

func OpenExternalMCPProfile(path, excludedPort, approvedTool string) (*ExternalMCPProfile, error) {
	if runtime.GOOS != "linux" || excludedPort == "" || (approvedTool != "" && !mcpcatalog.ValidProtectedTool(approvedTool)) {
		return nil, fail("mcp_external_configuration")
	}
	p := &ExternalMCPProfile{path: path, excludedPort: excludedPort, approvedTool: approvedTool}
	if _, _, err := p.Review(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *ExternalMCPProfile) approvedAuthority(c *mcpcatalog.ProtectedCatalog) bool {
	_, port, err := net.SplitHostPort(c.Authority())
	return err == nil && port != p.excludedPort
}

// Review reads only the local profile. The private digest never gets serialized
// to the browser and must still match when the one-shot review is consumed.
func (p *ExternalMCPProfile) Review() (ExternalMCPConnection, [32]byte, error) {
	root, e := openMCPProtectedRoot(p.path)
	if e != nil {
		return ExternalMCPConnection{}, [32]byte{}, e
	}
	defer root.Close()
	snapshot, digest, e := loadMCPProtected(root, filepath.Base(p.path))
	if e != nil {
		switch e.Error() {
		case "mcp_protected_disconnected":
			return ExternalMCPConnection{State: "disconnected"}, [32]byte{}, nil
		case "mcp_oauth_refresh_unconfirmed":
			return ExternalMCPConnection{State: "refresh_unconfirmed"}, [32]byte{}, nil
		}
		if pending, digest, err := p.reviewBrowserOAuth(root); err == nil {
			return ExternalMCPConnection{State: "oauth_pending", Endpoint: pending.Endpoint, Issuer: pending.Issuer, Scope: pending.Scope}, digest, nil
		}
		return ExternalMCPConnection{}, [32]byte{}, e
	}
	if !p.approvedAuthority(snapshot.catalog) || strings.Contains(p.approvedTool, snapshot.config.Token) {
		return ExternalMCPConnection{}, [32]byte{}, fail("mcp_external_configuration")
	}
	view := ExternalMCPConnection{State: "connected", RequireHappyApproval: snapshot.config.RequireHappyApproval, AccessExpired: snapshot.accessExpired(time.Now()), Endpoint: snapshot.config.Address, PrivateIP: snapshot.config.PrivateIP, RevocationEndpoint: snapshot.revokeEndpoint, Tool: p.approvedTool, ResourceNames: snapshot.config.Protocol != ""}
	if view.AccessExpired && len(snapshot.config.BrowserRegistration) != 0 {
		registration, _, err := browserMCPRegistration(snapshot.config)
		if err != nil {
			return ExternalMCPConnection{}, [32]byte{}, err
		}
		view.BrowserReauthorize, view.Issuer, view.Scope = true, registration.Issuer, registration.Scope
	}
	return view, digest, nil
}

// List is deliberately discovery-only, and a web review does not authorize a
// refresh or tool invocation. Expired authorization needs its own consent.
func (p *ExternalMCPProfile) List(ctx context.Context, approved [32]byte) (names []string, limited bool, err error) {
	err = p.withLiveConnection(ctx, approved, func(c *mcpcatalog.ProtectedCatalog) error {
		var e error
		names, limited, e = c.ListReviewedMetadata(ctx)
		return e
	})
	return names, limited, err
}

// ListResources uses the same reviewed connection and sends one bounded names-only read.
func (p *ExternalMCPProfile) ListResources(ctx context.Context, approved [32]byte) (names []string, limited bool, err error) {
	err = p.withLiveConnection(ctx, approved, func(c *mcpcatalog.ProtectedCatalog) error {
		var e error
		names, limited, e = c.ListReviewedResourceNames(ctx)
		return e
	})
	return names, limited, err
}

// ListResourcePages reads bounded names only within a fresh, reviewed session.
func (p *ExternalMCPProfile) ListResourcePages(ctx context.Context, approved [32]byte, alive func() bool) ([]string, bool, error) {
	var names []string
	var limited bool
	err := withMCPProtectedInput(ctx, p.path, approved, func(root *os.Root, _ *os.File, selection *mcpProtectedSnapshot) error {
		check := func() bool {
			current, digest, err := loadMCPProtected(root, filepath.Base(p.path))
			return err == nil && digest == approved && alive != nil && alive() &&
				p.approvedAuthority(current.catalog) && !current.accessExpired(time.Now())
		}
		if !check() || strings.Contains(p.approvedTool, selection.config.Token) {
			return fail("mcp_protected_changed")
		}
		var err error
		names, limited, err = selection.catalog.ListReviewedResourcePages(ctx, check)
		if !check() {
			return fail("mcp_protected_changed")
		}
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return names, limited, nil
}

// CallApproved dispatches only the one name enrolled by the native operator.
// No name, argument, model instruction or side effect definition comes from HTTP.
func (p *ExternalMCPProfile) CallApproved(ctx context.Context, approved [32]byte, reviewedTool string) (text string, err error) {
	if p.approvedTool == "" || p.approvedTool != reviewedTool {
		return "", fail("mcp_external_not_available")
	}
	err = p.withLiveConnection(ctx, approved, func(c *mcpcatalog.ProtectedCatalog) error {
		var e error
		text, e = c.CallReviewed(ctx, p.approvedTool)
		return e
	})
	return text, err
}

func (p *ExternalMCPProfile) withLiveConnection(ctx context.Context, approved [32]byte, witness func(*mcpcatalog.ProtectedCatalog) error) error {
	return withMCPProtectedInput(ctx, p.path, approved, func(_ *os.Root, _ *os.File, s *mcpProtectedSnapshot) error {
		if !p.approvedAuthority(s.catalog) || strings.Contains(p.approvedTool, s.config.Token) {
			return fail("mcp_external_configuration")
		}
		if s.accessExpired(time.Now()) {
			return fail("mcp_protected_access_expired")
		}
		return witness(s.catalog)
	})
}

func (p *ExternalMCPProfile) Disconnect(ctx context.Context, approved [32]byte, revoke bool) error {
	if revoke {
		return RevokeMCPProtectedInput(ctx, p.path, approved)
	}
	return DisconnectMCPProtectedInput(ctx, p.path, approved)
}
