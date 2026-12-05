// Package davsource supports bounded WebDAV operations. The native
// transport defaults to loopback; a registered private peer is explicit.
package davsource

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"happy.local/happy/internal/managementorigin"
)

var (
	ErrInput        = errors.New("dav_source_input")
	ErrUnavailable  = errors.New("dav_source_unavailable")
	ErrResponse     = errors.New("dav_source_response")
	ErrAccessDenied = errors.New("dav_source_access_denied")
)

type Entry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
	ETag      string `json:"etag,omitempty"`
}

// SizedEntry retains exact bounded metadata for read-only file consumers.
type SizedEntry struct {
	Entry
	Size int64
}

const requestSized = `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/><d:getcontentlength/></d:prop></d:propfind>`

const request = `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>`

const requestETag = `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/></d:prop></d:propfind>`

func nativeDialIP(privateLAN bool, pinned []string) (string, error) {
	if len(pinned) > 1 {
		return "", ErrInput
	}
	if len(pinned) == 0 || pinned[0] == "" {
		return "", nil
	}
	ip, e := netip.ParseAddr(pinned[0])
	if !privateLAN || e != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != pinned[0] {
		return "", ErrInput
	}
	return ip.String(), nil
}

func nativeTransport(parent context.Context, endpoint string, ca *x509.Certificate, privateLAN bool, pinned ...string) (*url.URL, *http.Transport, error) {
	if len(endpoint) == 0 || len(endpoint) > 2048 || ca == nil || !ca.IsCA || parent == nil || parent.Err() != nil {
		return nil, nil, ErrInput
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(endpoint, "#") ||
		u.User != nil || u.Opaque != "" || endpoint != u.String() || !safeCollectionPath(u) {
		return nil, nil, ErrInput
	}
	dialIP, err := nativeDialIP(privateLAN, pinned)
	if err != nil {
		return nil, nil, err
	}
	parseOrigin := managementorigin.Parse
	if dialIP != "" {
		parseOrigin = managementorigin.ParsePinnedDNSProvider
	} else if privateLAN {
		parseOrigin = managementorigin.ParsePrivateHTTPSProvider
	}
	origin, err := parseOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return nil, nil, ErrInput
	}
	host, dialHost := origin.Hostname(), "127.0.0.1"
	if dialIP != "" {
		dialHost = dialIP
	} else if privateLAN {
		dialHost = host
	} else if host != "127.0.0.1" && host != "localhost" {
		return nil, nil, ErrInput
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	address := net.JoinHostPort(dialHost, origin.Port())
	t := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: origin.Hostname(), RootCAs: roots},
		DialContext: func(ctx context.Context, _, requested string) (net.Conn, error) {
			if requested != origin.Host {
				return nil, ErrInput
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		},
	}
	return u, t, nil
}

// ValidateLoopback checks startup configuration without contacting the source
// and forbids accidentally pointing at the Happy management listener itself.
func ValidateLoopback(endpoint string, ca *x509.Certificate, excludedPort string) error {
	return ValidateNative(endpoint, ca, excludedPort, false)
}

// ValidateNative is offline. Private LAN admits only a registered literal
// RFC 1918 IPv4 address, and TLS must verify that exact address as an IP SAN.
func ValidateNative(endpoint string, ca *x509.Certificate, excludedPort string, privateLAN bool, pinned ...string) error {
	u, transport, err := nativeTransport(context.Background(), endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	if u.Port() == excludedPort {
		return ErrInput
	}
	return nil
}

func ListLoopback(parent context.Context, endpoint string, ca *x509.Certificate) ([]Entry, error) {
	return ListLoopbackAuthorized(parent, endpoint, ca, nil)
}

func ListLoopbackAuthorized(parent context.Context, endpoint string, ca *x509.Certificate, credentials *Credentials) ([]Entry, error) {
	return ListNative(parent, endpoint, ca, credentials, false)
}

func ListNative(parent context.Context, endpoint string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]Entry, error) {
	return ListNativeFolder(parent, endpoint, nil, ca, credentials, privateLAN, pinned...)
}

func ListNativeFolder(parent context.Context, endpoint string, folder []string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]Entry, error) {
	return listNativeFolder(parent, endpoint, folder, ca, credentials, false, privateLAN, pinned...)
}

// ListNativeFolderWithETags exposes only unambiguous strong file validators.
func ListNativeFolderWithETags(parent context.Context, endpoint string, folder []string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]Entry, error) {
	return listNativeFolder(parent, endpoint, folder, ca, credentials, true, privateLAN, pinned...)
}

func listNativeFolder(parent context.Context, endpoint string, folder []string, ca *x509.Certificate, credentials *Credentials, includeETags, privateLAN bool, pinned ...string) ([]Entry, error) {
	rows, err := listNativeRows(parent, endpoint, folder, ca, credentials, includeETags, false, privateLAN, pinned...)
	if err != nil {
		return nil, err
	}
	return entryNames(rows), nil
}
func ListNativeSizedFolder(parent context.Context, endpoint string, folder []string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]SizedEntry, error) {
	return listNativeRows(parent, endpoint, folder, ca, credentials, true, true, privateLAN, pinned...)
}
func listNativeRows(parent context.Context, endpoint string, folder []string, ca *x509.Certificate, credentials *Credentials, includeETags, includeSize, privateLAN bool, pinned ...string) ([]SizedEntry, error) {
	u, t, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return nil, err
	}
	defer t.CloseIdleConnections()
	if err := selectFolder(u, folder); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	properties := request
	if includeSize {
		properties = requestSized
	} else if includeETags {
		properties = requestETag
	}
	r, err := http.NewRequestWithContext(ctx, "PROPFIND", u.String(), strings.NewReader(properties))
	if err != nil {
		return nil, ErrInput
	}
	if err := credentials.bind(r, endpoint, ca, privateLAN, pinned...); err != nil {
		return nil, err
	}
	r.Header.Set("Depth", "1")
	r.Header.Set("Content-Type", "application/xml; charset=utf-8")
	// RoundTrip deliberately does not follow redirects or consult a proxy.
	res, err := t.RoundTrip(r)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return nil, ErrAccessDenied
	}
	if res.StatusCode != http.StatusMultiStatus {
		return nil, ErrUnavailable
	}
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(data) > limit {
		return nil, ErrResponse
	}
	return decodeListRows(u, data, includeETags, includeSize)
}

type resourceType struct {
	Collection []struct{} `xml:"DAV: collection"`
}
type etagProperty struct {
	Text  string     `xml:",chardata"`
	Child []struct{} `xml:",any"`
}
type property struct {
	Type []resourceType `xml:"DAV: resourcetype"`
	ETag []etagProperty `xml:"DAV: getetag"`
	Size []etagProperty `xml:"DAV: getcontentlength"`
}
type propstat struct {
	Prop   []property `xml:"DAV: prop"`
	Status []string   `xml:"DAV: status"`
}
type response struct {
	Href     []string   `xml:"DAV: href"`
	Propstat []propstat `xml:"DAV: propstat"`
	Status   []string   `xml:"DAV: status"`
}
type multistatus struct {
	XMLName   xml.Name   `xml:"DAV: multistatus"`
	Responses []response `xml:"DAV: response"`
}
