package davsource

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Credentials are opaque and scoped to one exact collection and TLS root.
// No input is forwarded in a URL, response, diagnostic, or redirect.
type Credentials struct {
	endpoint, username, password, privateIP string
	privateLAN                              bool
	root                                    [32]byte
}

func NewCredentials(endpoint, username, password string, ca *x509.Certificate) (*Credentials, error) {
	return NewNativeCredentials(endpoint, username, password, ca, false)
}

func NewNativeCredentials(endpoint, username, password string, ca *x509.Certificate, privateLAN bool, pinned ...string) (*Credentials, error) {
	printable := func(s string, maximum int) bool {
		if s == "" || len(s) > maximum {
			return false
		}
		for _, r := range s {
			if r < 0x20 || r > 0x7e {
				return false
			}
		}
		return true
	}
	ip, err := nativeDialIP(privateLAN, pinned)
	if err != nil {
		return nil, err
	}
	if !printable(username, 128) || strings.Contains(username, ":") || strings.TrimSpace(username) != username ||
		!printable(password, 1024) || ValidateNative(endpoint, ca, "", privateLAN, ip) != nil {
		return nil, ErrInput
	}
	return &Credentials{endpoint: endpoint, username: username, password: password, privateIP: ip, privateLAN: privateLAN, root: sha256.Sum256(ca.Raw)}, nil
}

func (Credentials) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private WebDAV credentials]")
}
func (Credentials) MarshalJSON() ([]byte, error) {
	return []byte(`"[private WebDAV credentials]"`), nil
}

// AccountBinding compares account names within one separately pinned catalog
// revision. It is not a credential and cannot be used to authorize a request.
type AccountBinding struct{ user [32]byte }

func (c *Credentials) AccountBinding() AccountBinding {
	if c == nil {
		return AccountBinding{}
	}
	return AccountBinding{sha256.Sum256([]byte(c.username))}
}

// Matches reports whether two opaque credentials permit the same request.
// It does not export either the Basic authority or the private binding.
func (c *Credentials) Matches(other *Credentials) bool {
	return c != nil && other != nil && c.endpoint == other.endpoint && c.root == other.root &&
		c.privateIP == other.privateIP && c.privateLAN == other.privateLAN &&
		(subtle.ConstantTimeCompare([]byte(c.username), []byte(other.username))&
			subtle.ConstantTimeCompare([]byte(c.password), []byte(other.password))) == 1
}

func (c *Credentials) bind(r *http.Request, endpoint string, ca *x509.Certificate, privateLAN bool, pinned ...string) error {
	if c == nil {
		return nil
	}
	ip, err := nativeDialIP(privateLAN, pinned)
	if err != nil || c.privateIP != ip || c.privateLAN != privateLAN || ca == nil || c.endpoint != endpoint || c.root != sha256.Sum256(ca.Raw) {
		return ErrInput
	}
	r.SetBasicAuth(c.username, c.password)
	return nil
}
