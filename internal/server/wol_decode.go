package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

var wolIDPattern = regexp.MustCompile(`^[0-9a-f]{48}$`)
var wolNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

func decodeWOL(w http.ResponseWriter, r *http.Request, out any) bool {
	invalid := func() bool { problem(w, 400, "invalid_input"); return false }
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	defer clear(raw)
	typ := reflect.TypeOf(out).Elem()
	fields := map[string]bool{}
	required := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")
		fields[tag[0]] = true
		if len(tag) == 1 {
			required[tag[0]] = true
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	seen := map[string]bool{}
	for d.More() {
		token, e = d.Token()
		name, ok := token.(string)
		if e != nil || !ok || !fields[name] || seen[name] {
			return invalid()
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return invalid()
		}
	}
	token, e = d.Token()
	if e != nil || token != json.Delim('}') {
		return invalid()
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return invalid()
	}
	for key := range required {
		if !seen[key] {
			return invalid()
		}
	}
	if json.Unmarshal(raw, out) != nil {
		return invalid()
	}
	v := reflect.ValueOf(out).Elem()
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		field := v.Field(i)
		if !seen[name] {
			continue
		}
		switch name {
		case "name":
			if !wolNamePattern.MatchString(field.String()) {
				return invalid()
			}
		case "planId", "jobId", "reviewId", "acknowledgmentId":
			if !wolIDPattern.MatchString(field.String()) {
				return invalid()
			}
		}
	}
	return true
}
func writeWOL(w http.ResponseWriter, v any) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw)+1 > 16<<10 {
		problem(w, 503, "wol_receipt_invalid")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(append(raw, '\n'))
}
