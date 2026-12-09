package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// OIDCCredentials is an immutable startup snapshot of an explicitly supplied
// owner-private file. The creating caller owns Close; it must stop the Gateway
// before clearing the snapshot. No public configuration/API can load a file.
type OIDCCredentials struct {
	mu      sync.Mutex
	closed  bool
	secrets map[string][]byte
	trust   map[string]oidcIssuerTrust
}

func (*OIDCCredentials) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private OIDC credentials]") }
func (*OIDCCredentials) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
func LoadOIDCCredentials(path string) (*OIDCCredentials, error) {
	raw, e := readLocalPrivateInput(path, 64<<10)
	if e != nil {
		return nil, fail("oidc_credentials_unavailable")
	}
	defer clear(raw)
	return parseOIDCCredentials(raw)
}
func parseOIDCCredentials(raw []byte) (*OIDCCredentials, error) {
	bad := func() (*OIDCCredentials, error) { return nil, fail("oidc_credentials_unavailable") }
	var envelope struct {
		Version   int             `json:"version"`
		Providers json.RawMessage `json:"providers"`
	}
	if strictObject(raw, map[string]bool{"version": true, "providers": true}, &envelope) != nil || (envelope.Version != 1 && envelope.Version != 2) {
		return bad()
	}
	defer clear(envelope.Providers)
	d := json.NewDecoder(bytes.NewReader(envelope.Providers))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return bad()
	}
	out := &OIDCCredentials{secrets: map[string][]byte{}, trust: map[string]oidcIssuerTrust{}}
	seen := map[string]bool{}
	success := false
	defer func() {
		if !success {
			out.Close()
		}
	}()
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return bad()
		}
		id, ok := token.(string)
		if !ok || !namePattern.MatchString(id) || len(seen) >= 16 {
			return bad()
		}
		if seen[id] {
			return bad()
		}
		seen[id] = true
		var entry json.RawMessage
		if d.Decode(&entry) != nil {
			return bad()
		}
		secret, trust, e := parseOIDCPrivateProvider(entry, envelope.Version)
		clear(entry)
		if e != nil {
			return bad()
		}
		if len(secret) > 0 {
			out.secrets[id] = secret
		}
		if trust.roots != nil {
			out.trust[id] = trust
		}
	}
	token, e = d.Token()
	if e != nil || token != json.Delim('}') || len(seen) == 0 {
		return bad()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return bad()
	}
	success = true
	return out, nil
}

// hasClientSecret reports only local snapshot membership; it never copies or exposes bytes.
func (c *OIDCCredentials) hasClientSecret(providerID string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && len(c.secrets[providerID]) != 0
}

func (c *OIDCCredentials) ResolveOIDCSecret(ctx context.Context, providerID string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return nil, fail("oidc_credentials_unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.secrets[providerID]
	if c.closed || !ok || ctx.Err() != nil {
		return nil, fail("oidc_credentials_unavailable")
	}
	return bytes.Clone(v), nil
}
func (c *OIDCCredentials) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	clear(c.trust)
	for id, v := range c.secrets {
		clear(v)
		delete(c.secrets, id)
	}
}
