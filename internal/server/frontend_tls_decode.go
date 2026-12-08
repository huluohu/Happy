package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Sensitive routes reject duplicate/case-aliased names at every typed level before
// decoding; encoding/json's normal case folding is not an approval contract.
func decodeFrontendTLS(w http.ResponseWriter, r *http.Request, out any) bool {
	invalid := func() bool { problem(w, 400, "invalid_input"); return false }
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	limit := int64(64 << 10)
	if r.URL.Path == "/api/http/tls/material" || r.URL.Path == "/api/http/tls/manual-custody" {
		limit = 16 << 10
	} else if r.URL.Path == "/api/http/tls/compose-pair-setup" {
		limit = 96 << 10
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil {
		return invalid()
	}
	defer clear(raw)
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	typ := reflect.TypeOf(out)
	if typ == nil || typ.Kind() != reflect.Pointer || typ.Elem().Kind() != reflect.Struct {
		return invalid()
	}
	typ = typ.Elem()
	if !exactFrontendValue(raw, typ, 0) {
		return invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return invalid()
	}
	return true
}

// Bounds and exact names apply recursively to explicit certificate/host lists.
func exactFrontendValue(raw []byte, typ reflect.Type, depth int) bool {
	if depth > 4 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	switch typ.Kind() {
	case reflect.Pointer:
		if typ == reflect.TypeFor[*core.HTTPPlaintextPolicy]() {
			return exactFrontendValue(raw, typ.Elem(), depth)
		}
		return true
	case reflect.Struct:
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if tag != "" && tag != "-" {
				fields[tag] = f.Type
			}
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		token, e := d.Token()
		if e != nil || token != json.Delim('{') {
			return false
		}
		seen := map[string]bool{}
		for d.More() {
			token, e = d.Token()
			if e != nil {
				return false
			}
			name, ok := token.(string)
			field, exists := fields[name]
			if !ok || !exists || seen[name] {
				return false
			}
			seen[name] = true
			var value json.RawMessage
			if d.Decode(&value) != nil {
				return false
			}
			// Generic Spec preserves the existing JSON semantics of unrelated
			// fields (notably explicit null for clearing CORS/network/headers).
			// Only the new security policy receives recursive exact validation;
			// core validation still owns all legacy values.
			valid := true
			if typ != reflect.TypeFor[core.Spec]() || name == "httpPlaintext" {
				valid = exactFrontendValue(value, field, depth+1)
			}
			clear(value)
			if !valid {
				return false
			}
		}
		token, e = d.Token()
		if e != nil || token != json.Delim('}') {
			return false
		}
		var tail any
		return d.Decode(&tail) == io.EOF
	case reflect.Slice:
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return false
		}
		defer func() {
			for _, v := range values {
				clear(v)
			}
		}()
		limit := 128
		if typ.Elem().Kind() == reflect.Struct {
			limit = 16
		}
		if len(values) > limit {
			return false
		}
		for _, value := range values {
			if !exactFrontendValue(value, typ.Elem(), depth+1) {
				return false
			}
		}
		return true
	default:
		value := reflect.New(typ).Interface()
		return json.Unmarshal(raw, value) == nil
	}
}
