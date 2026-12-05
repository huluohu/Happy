package core

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"

	"happy.local/happy/internal/oidcauth"
)

type oidcIssuerTrust struct {
	issuer string
	roots  *x509.CertPool
}

func oidcPrivateAuthority(raw string) (string, bool) {
	v, e := url.Parse(raw)
	if e != nil || len(raw) > 2048 || v.Scheme != "https" || v.Hostname() == "" ||
		v.User != nil || v.RawQuery != "" || v.ForceQuery || v.Fragment != "" ||
		v.Opaque != "" || v.RawPath != "" || strings.Contains(v.Host, "%") || v.String() != raw {
		return "", false
	}
	return v.Host, true
}

func parseOIDCPrivateProvider(entry []byte, version int) ([]byte, oidcIssuerTrust, error) {
	bad := func() ([]byte, oidcIssuerTrust, error) {
		return nil, oidcIssuerTrust{}, fail("oidc_credentials_unavailable")
	}
	var v struct {
		Secret json.RawMessage `json:"clientSecret"`
		Issuer json.RawMessage `json:"issuer"`
		Roots  json.RawMessage `json:"trustRoots"`
	}
	defer func() { clear(v.Secret) }()
	fields := map[string]bool{"clientSecret": true}
	if version == 2 {
		fields["issuer"] = true
		fields["trustRoots"] = true
	}
	if strictObject(entry, fields, &v) != nil {
		return bad()
	}
	var trust oidcIssuerTrust
	if len(v.Issuer) != 0 || len(v.Roots) != 0 {
		var encoded []string
		if json.Unmarshal(v.Issuer, &trust.issuer) != nil || json.Unmarshal(v.Roots, &encoded) != nil || len(encoded) < 1 || len(encoded) > 4 {
			return bad()
		}
		if _, ok := oidcPrivateAuthority(trust.issuer); !ok {
			return bad()
		}
		trust.roots = x509.NewCertPool()
		seen := map[string]bool{}
		for _, b64 := range encoded {
			if len(b64) > base64.StdEncoding.EncodedLen(8192) || seen[b64] {
				return bad()
			}
			seen[b64] = true
			der, e := base64.StdEncoding.Strict().DecodeString(b64)
			if e != nil || len(der) == 0 || len(der) > 8192 || base64.StdEncoding.EncodeToString(der) != b64 {
				return bad()
			}
			cert, e := x509.ParseCertificate(der)
			if e != nil || !cert.BasicConstraintsValid || !cert.IsCA ||
				cert.KeyUsage&x509.KeyUsageCertSign == 0 || !bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
				cert.CheckSignatureFrom(cert) != nil {
				return bad()
			}
			trust.roots.AddCert(cert)
		}
	}
	var secret []byte
	if len(v.Secret) != 0 {
		var encoded string
		if json.Unmarshal(v.Secret, &encoded) != nil || len(encoded) > base64.StdEncoding.EncodedLen(4096) {
			return bad()
		}
		var e error
		secret, e = base64.StdEncoding.Strict().DecodeString(encoded)
		if e != nil || len(secret) == 0 || len(secret) > 4096 || base64.StdEncoding.EncodeToString(secret) != encoded {
			clear(secret)
			return bad()
		}
	}
	if len(secret) == 0 && trust.roots == nil {
		return bad()
	}
	return secret, trust, nil
}

// Private CA trust is a replacement for the current provider only, not a new
// system root. It may never follow a changed issuer or move across authorities.
func (c *OIDCCredentials) issuerRoots(config oidcauth.Config) (*x509.CertPool, error) {
	if c == nil {
		return nil, fail("oidc_credentials_unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, fail("oidc_credentials_unavailable")
	}
	trust, ok := c.trust[config.ProviderID]
	if !ok {
		return nil, nil
	}
	host, valid := oidcPrivateAuthority(config.Issuer)
	if !valid || trust.issuer != config.Issuer {
		return nil, fail("oidc_credentials_unavailable")
	}
	for _, raw := range []string{config.AuthorizationEndpoint, config.TokenEndpoint, config.JWKSURI} {
		if authority, ok := oidcPrivateAuthority(raw); !ok || authority != host {
			return nil, fail("oidc_credentials_unavailable")
		}
	}
	return trust.roots.Clone(), nil
}
