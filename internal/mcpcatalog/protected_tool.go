package mcpcatalog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"happy.local/happy/internal/managementorigin"
)

var ErrProtectedConfiguration = errors.New("mcp_protected_configuration")

// ErrProtectedCredentialsRejected means the TLS-authenticated MCP resource
// returned HTTP 401. It does not describe why or establish token revocation.
var ErrProtectedCredentialsRejected = errors.New("mcp_protected_credentials_rejected")
var protectedBearer = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,8}$`)

// ProtectedCatalog supports one separately confirmed call to a configured
// TLS resource. This native transport defaults to the same device or uses
// one explicitly selected private IPv4 peer. It does not acquire or refresh tokens.
type ProtectedCatalog struct {
	endpoint, authority, name, address, token string
	roots                                     *x509.CertPool
	protocol                                  string
}

func (ProtectedCatalog) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private MCP connection]")
}
func (ProtectedCatalog) MarshalJSON() ([]byte, error) {
	return []byte(`"[private MCP connection]"`), nil
}

func NewProtectedCatalog(endpoint string, root *x509.Certificate, bearer string) (*ProtectedCatalog, error) {
	return NewNativeProtectedCatalog(endpoint, root, bearer, false)
}

// NewNativeProtectedCatalog is offline. The private-LAN case uses a literal
// address, an operator-provided trust root and exact IP SAN verification.
func NewNativeProtectedCatalog(endpoint string, root *x509.Certificate, bearer string, privateLAN bool) (*ProtectedCatalog, error) {
	return NewNativeProtectedCatalogForProtocol(endpoint, root, bearer, privateLAN, "")
}

func NewNativeProtectedCatalogForProtocol(endpoint string, root *x509.Certificate, bearer string, privateLAN bool, protocol string) (*ProtectedCatalog, error) {
	return NewPinnedProtectedCatalog(endpoint, root, bearer, privateLAN, "", protocol)
}

// NewPinnedProtectedCatalog validates configuration offline. A named provider
// must be paired with one separately approved canonical RFC1918 IPv4 dial
// target; the name remains the TLS identity and original HTTP authority.
func NewPinnedProtectedCatalog(endpoint string, root *x509.Certificate, bearer string, privateLAN bool, privateIP, protocol string) (*ProtectedCatalog, error) {
	if !validProtectedBearer(bearer) || !ValidProtectedProtocol(protocol) {
		return nil, ErrProtectedConfiguration
	}
	selected, err := newProtectedAuthorityPinned(endpoint, root, privateLAN, privateIP)
	if err != nil {
		return nil, err
	}
	selected.token, selected.protocol = bearer, protocol
	return selected, nil
}

func validProtectedBearer(bearer string) bool {
	return len(bearer) >= 16 && len(bearer) <= 4096 && protectedBearer.MatchString(bearer)
}

func newProtectedAuthority(endpoint string, root *x509.Certificate, privateLAN bool) (*ProtectedCatalog, error) {
	return newProtectedAuthorityPinned(endpoint, root, privateLAN, "")
}

func newProtectedAuthorityPinned(endpoint string, root *x509.Certificate, privateLAN bool, privateIP string) (*ProtectedCatalog, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Path != "/mcp" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.User != nil || u.String() != endpoint ||
		root == nil || !root.IsCA || len(root.Raw) == 0 {
		return nil, ErrProtectedConfiguration
	}
	parseOrigin := managementorigin.Parse
	if privateIP != "" {
		ip, e := netip.ParseAddr(privateIP)
		if !privateLAN || e != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != privateIP {
			return nil, ErrProtectedConfiguration
		}
		parseOrigin = managementorigin.ParsePinnedDNSProvider
	} else if privateLAN {
		parseOrigin = managementorigin.ParsePrivateHTTPSProvider
	}
	origin, err := parseOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return nil, ErrProtectedConfiguration
	}
	host, dialHost := origin.Hostname(), "127.0.0.1"
	if privateIP != "" {
		dialHost = privateIP
	} else if privateLAN {
		dialHost = host
	} else if host != "127.0.0.1" && host != "localhost" {
		return nil, ErrProtectedConfiguration
	}
	pinned, err := x509.ParseCertificate(root.Raw)
	if err != nil || !pinned.IsCA {
		return nil, ErrProtectedConfiguration
	}
	roots := x509.NewCertPool()
	roots.AddCert(pinned)
	return &ProtectedCatalog{
		endpoint: endpoint, authority: u.Host, name: host, address: net.JoinHostPort(dialHost, origin.Port()),
		roots: roots,
	}, nil
}

func (p *ProtectedCatalog) Authority() string { return p.authority }

func ValidProtectedTool(name string) bool { return toolName.MatchString(name) }

// CallReviewed is for an operator who has approved the precise provider and
// reviewed the tool. Provider metadata is not a side-effect guarantee. There
// is no refresh, follow-up action, redirection or uncertain invocation retry.
func (p *ProtectedCatalog) CallReviewed(ctx context.Context, name string) (string, error) {
	if p == nil || p.roots == nil || p.token == "" || !ValidProtectedTool(name) {
		return "", ErrProtectedConfiguration
	}
	if isStandardProtectedProtocol(p.protocol) {
		return p.callStandardTool(ctx, name)
	}
	client, close := p.makeClient()
	defer close()
	result, err := callReviewedTool(ctx, catalogWire(p.endpoint, client, p.token), name)
	if err != nil {
		return "", err
	}
	if strings.Contains(result, p.token) {
		return "", errLocalToolResult
	}
	return result, nil
}

// ListReviewedMetadata projects only bounded tool names after provider
// discovery, without invoking a tool or exposing freeform metadata.
func (p *ProtectedCatalog) ListReviewedMetadata(ctx context.Context) ([]string, bool, error) {
	if p == nil || p.roots == nil || p.token == "" {
		return nil, false, ErrProtectedConfiguration
	}
	if isStandardProtectedProtocol(p.protocol) {
		return p.listStandardTools(ctx)
	}
	client, close := p.makeClient()
	defer close()
	names, limited, err := listToolNames(ctx, catalogWire(p.endpoint, client, p.token), true)
	if err != nil {
		return nil, false, err
	}
	safe := names[:0]
	for _, name := range names {
		if strings.Contains(name, p.token) {
			limited = true
			continue
		}
		safe = append(safe, name)
	}
	return safe, limited, nil
}

func (p *ProtectedCatalog) makeClient() (*http.Client, func()) {
	dial := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != p.authority {
				return nil, ErrProtectedConfiguration
			}
			return dial.DialContext(ctx, "tcp4", p.address)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: p.name, RootCAs: p.roots},
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8 << 10,
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, tr.CloseIdleConnections
}
