package waf

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Exact typed names, bounded documents, duplicate members and explicit nulls are
// rejected before the normal decoder can case-fold or silently overwrite them.
func exactJSON(raw []byte, typ reflect.Type, depth int) error {
	if depth > 6 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ErrPolicy
	}
	switch typ.Kind() {
	case reflect.Struct:
		allowed := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				allowed[name] = f.Type
			}
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		token, e := d.Token()
		if e != nil || token != json.Delim('{') {
			return ErrPolicy
		}
		seen := map[string]bool{}
		for d.More() {
			token, e = d.Token()
			if e != nil {
				return ErrPolicy
			}
			name, ok := token.(string)
			ft, known := allowed[name]
			if !ok || !known || seen[name] {
				return ErrPolicy
			}
			seen[name] = true
			var value json.RawMessage
			if d.Decode(&value) != nil || exactJSON(value, ft, depth+1) != nil {
				return ErrPolicy
			}
		}
		token, e = d.Token()
		if e != nil || token != json.Delim('}') {
			return ErrPolicy
		}
		if _, e = d.Token(); e != io.EOF {
			return ErrPolicy
		}
	case reflect.Slice:
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil || len(values) > 64 {
			return ErrPolicy
		}
		for _, v := range values {
			if exactJSON(v, typ.Elem(), depth+1) != nil {
				return ErrPolicy
			}
		}
	default:
		if json.Unmarshal(raw, reflect.New(typ).Interface()) != nil {
			return ErrPolicy
		}
	}
	return nil
}
func (p *Policy) UnmarshalJSON(raw []byte) error {
	type plain Policy
	if len(raw) > 131072 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || exactJSON(raw, reflect.TypeFor[plain](), 0) != nil {
		return ErrPolicy
	}
	var value plain
	if json.Unmarshal(raw, &value) != nil {
		return ErrPolicy
	}
	*p = Policy(value)
	return nil
}
func DecodePolicy(raw []byte) (Policy, error) {
	var p Policy
	if json.Unmarshal(raw, &p) != nil || validate(p) != nil {
		return Policy{}, ErrPolicy
	}
	return p, nil
}
func ValidatePolicy(p Policy) error { return validate(p) }
func DigestPolicy(p Policy) (string, error) {
	if validate(p) != nil {
		return "", ErrPolicy
	}
	return policyDigest(p), nil
}
