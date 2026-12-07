package acmeissuer

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"golang.org/x/crypto/acme"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The issuer may select resource locators only inside its fixed origin. Each
// locator is then bound to a role and the ONE original order, before the client
// receives the response and can follow an internal composite-method request.
func (g *guardedTransport) permit(raw, role string) error {
	if !g.inOrigin(raw) || g.intent.DNS01AccountURL != "" && (raw == g.intent.DNS01AccountURL || raw == g.intent.DNS01PreviousOrderURL) {
		return ErrDenied
	}
	if prior := g.roles[raw]; prior != "" && prior != role {
		return ErrDenied
	}
	g.roles[raw] = role
	return nil
}
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) || !scalarEscapes(raw) {
		return nil, ErrDenied
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 16 {
			return ErrDenied
		}
		v, e := d.Token()
		if e != nil {
			return e
		}
		if delim, ok := v.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, e := d.Token()
					if e != nil {
						return e
					}
					s, ok := key.(string)
					if !ok || seen[strings.ToLower(s)] {
						return ErrDenied
					}
					seen[strings.ToLower(s)] = true
					if e = walk(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return ErrDenied
				}
			case '[':
				for d.More() {
					if e = walk(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return ErrDenied
				}
			default:
				return ErrDenied
			}
		}
		return nil
	}
	if walk(0) != nil {
		return nil, ErrDenied
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, ErrDenied
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, ErrDenied
	}
	return object, nil
}
func stringField(m map[string]json.RawMessage, k string) string {
	var s string
	_ = json.Unmarshal(m[k], &s)
	return s
}
func (g *guardedTransport) observe(role string, res *http.Response, raw []byte) error {
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	if role == "nonce" || role == "certificate" {
		return nil
	}
	m, e := strictObject(raw)
	if e != nil {
		return e
	}
	switch role {
	case "directory":
		for field, role := range map[string]string{"newNonce": "nonce", "newAccount": "account-create", "newOrder": "order-create"} {
			if e = g.permit(stringField(m, field), role); e != nil {
				return e
			}
		}
	case "account-create":
		if !g.inOrigin(res.Header.Get("Location")) || stringField(m, "status") != "valid" {
			return ErrDenied
		}
		// Account KID is an identifier, not permission to invoke arbitrary account URLs.
	case "order-create", "order", "finalize":
		location := res.Header.Get("Location")
		if role == "order-create" {
			if g.orderURL != "" || g.permit(location, "order") != nil {
				return ErrDenied
			}
			g.orderURL = location
		} else if location != "" && location != g.orderURL {
			return ErrDenied
		}
		var identifiers []acme.AuthzID
		if json.Unmarshal(m["identifiers"], &identifiers) != nil || len(identifiers) != len(g.names) {
			return ErrDenied
		}
		expected := make([]acme.AuthzID, len(g.names))
		for i, name := range g.names {
			expected[i] = acme.AuthzID{Type: "dns", Value: name}
		}
		if !matchOwnedOrderIdentifiers(identifiers, expected, g.dnsPair) {
			return ErrDenied
		}
		finalize := stringField(m, "finalize")
		if g.finalizeURL == "" {
			if g.permit(finalize, "finalize") != nil {
				return ErrDenied
			}
			g.finalizeURL = finalize
		} else if finalize != g.finalizeURL {
			return ErrDenied
		}
		var authURLs []string
		if json.Unmarshal(m["authorizations"], &authURLs) != nil || len(authURLs) != len(g.names) {
			return ErrDenied
		}
		if g.authURLs == nil {
			seen := map[string]bool{}
			for i, u := range authURLs {
				if seen[u] || g.permit(u, "authorization") != nil {
					return ErrDenied
				}
				seen[u] = true
				if g.dnsPair {
					g.authNames[u] = ""
				} else {
					g.authNames[u] = g.names[i]
				}
			}
			g.authURLs = append([]string(nil), authURLs...)
		} else if !matchOwnedAuthSet(g.authURLs, authURLs, g.dnsPair) {
			return ErrDenied
		}
		status := stringField(m, "status")
		if status != "pending" && status != "ready" && status != "processing" && status != "valid" {
			return ErrDenied
		}
		cert := stringField(m, "certificate")
		if cert != "" {
			if status != "valid" || !g.finalized {
				return ErrDenied
			}
			if g.certURL == "" {
				if g.permit(cert, "certificate") != nil {
					return ErrDenied
				}
				g.certURL = cert
			} else if cert != g.certURL {
				return ErrDenied
			}
		}
	case "authorization":
		authStatus := stringField(m, "status")
		if authStatus != "pending" && authStatus != "valid" {
			return ErrDenied
		}
		var id struct{ Type, Value string }
		if json.Unmarshal(m["identifier"], &id) != nil || id.Type != "dns" || !g.bindOwnedAuthorization(res.Request.URL.String(), id.Value, m["wildcard"]) {
			return ErrDenied
		}
		var challenges []struct{ Type, URL, Token, Status string }
		if json.Unmarshal(m["challenges"], &challenges) != nil {
			return ErrDenied
		}
		for _, ch := range challenges {
			if ch.Type != g.challengeType() {
				continue
			}
			if (authStatus == "pending" && ch.Status != "pending") || (authStatus == "valid" && ch.Status != "pending" && ch.Status != "valid") || !challengeTokenValid(ch.Token) || g.permit(ch.URL, "challenge") != nil {
				return ErrDenied
			}
			if old := g.tokens[ch.URL]; old != "" && old != ch.Token {
				return ErrDenied
			}
			g.tokens[ch.URL] = ch.Token
		}
	case "challenge":
		challengeStatus := stringField(m, "status")
		if challengeStatus != "pending" && challengeStatus != "processing" && challengeStatus != "valid" {
			return ErrDenied
		}
		if stringField(m, "type") != g.challengeType() || stringField(m, "url") != res.Request.URL.String() || stringField(m, "token") != g.tokens[res.Request.URL.String()] {
			return ErrDenied
		}
	default:
		return ErrDenied
	}
	return nil
}

// encoding/json replaces unmatched UTF-16 surrogate escapes. Reject them rather
// than validating a different scalar value from the issuer's original bytes.
func scalarEscapes(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		v, e := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if e != nil {
			return false
		}
		i += 4
		if v >= 0xdc00 && v <= 0xdfff {
			return false
		}
		if v >= 0xd800 && v <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, e := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if e != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}
