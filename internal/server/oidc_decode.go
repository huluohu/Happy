package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"io"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"
)

func decodeOIDCInput(w http.ResponseWriter, r *http.Request, out any) bool {
	invalid := func() bool { problem(w, 400, "invalid_input"); return false }
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil {
		return invalid()
	}
	defer clear(raw)
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !oidcUniqueJSON(d, 0) {
		return invalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	typ := reflect.TypeOf(out)
	if typ == nil || typ.Kind() != reflect.Pointer || typ.Elem().Kind() != reflect.Struct || !exactFrontendValue(raw, typ.Elem(), 0) {
		return invalid()
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return invalid()
	}
	return true
}
func oidcUniqueJSON(d *json.Decoder, depth int) bool {
	if depth > 8 {
		return false
	}
	token, e := d.Token()
	if e != nil {
		return false
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return true
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return false
			}
			s, ok := key.(string)
			if !ok || seen[s] || len(seen) >= 128 {
				return false
			}
			seen[s] = true
			if !oidcUniqueJSON(d, depth+1) {
				return false
			}
		}
		token, e = d.Token()
		return e == nil && token == json.Delim('}')
	case '[':
		n := 0
		for d.More() {
			n++
			if n > 128 || !oidcUniqueJSON(d, depth+1) {
				return false
			}
		}
		token, e = d.Token()
		return e == nil && token == json.Delim(']')
	default:
		return false
	}
}
