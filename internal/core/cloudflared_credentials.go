package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"unicode/utf8"

	"happy.local/happy/internal/cloudflaredmanager"
	"happy.local/happy/internal/jsonbound"
)

// CloudflaredCredentials snapshots explicit owner-private official named-tunnel
// credential files. No public configuration/API may select a native path. The
// startup owner must stop and drain consumers before Close; returned copies
// belong to the caller and cannot be revoked or cleared by this object.
type CloudflaredCredentials struct {
	mu        sync.Mutex
	closed    bool
	documents map[string][]byte
}

func (*CloudflaredCredentials) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private cloudflared credentials]")
}
func (*CloudflaredCredentials) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// LoadCloudflaredCredentials accepts at most sixteen explicit private files,
// using the existing native ACL/ancestry admission. Duplicate IDs fail the whole
// snapshot; file order never decides which account/secret owns a tunnel ID.
func LoadCloudflaredCredentials(paths ...string) (*CloudflaredCredentials, error) {
	bad := func() (*CloudflaredCredentials, error) { return nil, fail("cloudflared_credentials_unavailable") }
	if len(paths) < 1 || len(paths) > 16 {
		return bad()
	}
	out := &CloudflaredCredentials{documents: map[string][]byte{}}
	success := false
	defer func() {
		if !success {
			out.Close()
		}
	}()
	for _, path := range paths {
		raw, e := readLocalPrivateInput(path, 16<<10)
		if e != nil {
			return bad()
		}
		id, doc, e := parseCloudflaredCredential(raw)
		clear(raw)
		if e != nil {
			return bad()
		}
		if _, exists := out.documents[id]; exists {
			clear(doc)
			return bad()
		}
		out.documents[id] = doc
	}
	success = true
	return out, nil
}

func parseCloudflaredCredential(raw []byte) (string, []byte, error) {
	bad := func() (string, []byte, error) { return "", nil, fail("cloudflared_credentials_unavailable") }
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return bad()
	}
	var fields map[string]json.RawMessage
	if strictObject(raw, map[string]bool{"AccountTag": true, "TunnelSecret": true, "TunnelID": true, "Endpoint": true}, &fields) != nil {
		return bad()
	}
	defer func() {
		for _, v := range fields {
			clear(v)
		}
	}()
	// Go strings/decoder temporaries cannot be physically erased. Clearing owned
	// buffers is hygiene, not a promise of complete memory erasure.
	values := map[string]string{}
	defer clear(values)
	for _, key := range []string{"AccountTag", "TunnelSecret", "TunnelID"} {
		v, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return bad()
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			return bad()
		}
		values[key] = s
	}
	if endpoint, ok := fields["Endpoint"]; ok {
		var s string
		if bytes.Equal(bytes.TrimSpace(endpoint), []byte("null")) || json.Unmarshal(endpoint, &s) != nil || s != "" {
			return bad()
		}
	}
	account := values["AccountTag"]
	if len(account) != 32 {
		return bad()
	}
	for _, c := range account {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return bad()
		}
	}
	id := values["TunnelID"]
	if !cloudflaredmanager.ValidTunnelID(id) {
		return bad()
	}
	secret := values["TunnelSecret"]
	decoded, e := base64.StdEncoding.Strict().DecodeString(secret)
	defer clear(decoded)
	if e != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != secret {
		return bad()
	}
	// Canonical vendor document only. In particular, never let cloudflared's
	// backwards-compatible TunnelID overwrite rebind a foreign credential file.
	doc, e := json.Marshal(struct {
		AccountTag   string
		TunnelSecret string
		TunnelID     string
	}{account, secret, id})
	if e != nil {
		return bad()
	}
	return id, doc, nil
}

func (c *CloudflaredCredentials) ResolveCloudflaredCredential(ctx context.Context, tunnelID string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !cloudflaredmanager.ValidTunnelID(tunnelID) {
		return nil, fail("cloudflared_credentials_unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, ok := c.documents[tunnelID]
	if c.closed || !ok || ctx.Err() != nil {
		return nil, fail("cloudflared_credentials_unavailable")
	}
	return bytes.Clone(raw), nil
}
func (c *CloudflaredCredentials) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	for id, raw := range c.documents {
		clear(raw)
		delete(c.documents, id)
	}
}
