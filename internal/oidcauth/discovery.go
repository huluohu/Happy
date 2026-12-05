package oidcauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
)

// Duplicate JSON member names are rejected at every nesting level. Unrecognized
// metadata/claim extensions remain interoperable but cannot override known data.
func strictDecode(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if checkValue(d, 0) != nil {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	if exactFieldNames(raw, reflect.TypeOf(out)) != nil {
		return ErrInvalid
	}
	if json.Unmarshal(raw, out) != nil {
		return ErrInvalid
	}
	return nil
}

// encoding/json otherwise accepts case-insensitive struct aliases (ISS, KID),
// which are not the registered case-sensitive OIDC/JOSE field names. Validate
// nested known fields before decoding; unrelated extension fields stay legal.
func exactFieldNames(raw json.RawMessage, typ reflect.Type) error {
	if typ == nil {
		return ErrInvalid
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return ErrInvalid
		}
		for key, value := range fields {
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				name := strings.Split(field.Tag.Get("json"), ",")[0]
				if name == "-" {
					continue
				}
				if name == "" {
					name = field.Name
				}
				if strings.EqualFold(key, name) {
					if key != name {
						return ErrInvalid
					}
					if exactFieldNames(value, field.Type) != nil {
						return ErrInvalid
					}
					break
				}
			}
		}
	case reflect.Slice, reflect.Array:
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return ErrInvalid
		}
		for _, value := range values {
			if exactFieldNames(value, typ.Elem()) != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}

func checkValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return ErrInvalid
	}
	t, e := d.Token()
	if e != nil {
		return ErrInvalid
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok || seen[s] {
				return ErrInvalid
			}
			seen[s] = true
			if checkValue(d, depth+1) != nil {
				return ErrInvalid
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('}') {
			return ErrInvalid
		}
	case '[':
		for d.More() {
			if checkValue(d, depth+1) != nil {
				return ErrInvalid
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim(']') {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
func (c *Client) discovery(ctx context.Context) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL(c.cfg.Issuer), nil)
	if e != nil {
		return ErrInvalid
	}
	raw, e := c.fetch(req)
	if e != nil {
		return e
	}
	var d struct {
		Issuer        string   `json:"issuer"`
		Authorization string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		JWKS          string   `json:"jwks_uri"`
		Responses     []string `json:"response_types_supported"`
		Subjects      []string `json:"subject_types_supported"`
		Algorithms    []string `json:"id_token_signing_alg_values_supported"`
		Auth          []string `json:"token_endpoint_auth_methods_supported"`
		PKCE          []string `json:"code_challenge_methods_supported"`
	}
	if strictDecode(raw, &d) != nil || d.Issuer != c.cfg.Issuer || d.Authorization != c.cfg.AuthorizationEndpoint || d.Token != c.cfg.TokenEndpoint || d.JWKS != c.cfg.JWKSURI || !contains(d.Responses, "code") || len(d.Subjects) == 0 {
		return ErrInvalid
	}
	auth := d.Auth
	if auth == nil {
		auth = []string{"client_secret_basic"}
	}
	if !contains(auth, c.cfg.ClientAuth) {
		return ErrInvalid
	}
	if len(d.PKCE) > 0 && !contains(d.PKCE, "S256") {
		return ErrInvalid
	}
	for _, a := range c.cfg.Algorithms {
		if !contains(d.Algorithms, a) {
			return ErrInvalid
		}
	}
	return nil
}
