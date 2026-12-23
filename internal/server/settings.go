package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

var errSettingsShape = errors.New("invalid_input")

// publicSettings is what the sign-in and setup pages show before anyone has
// signed in: the instance's name and how long a new password must be.
func (s *Server) publicSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	current := s.gateway.Settings()
	write(w, 200, map[string]any{"instanceName": current.InstanceName, "passwordMinLength": current.PasswordMinLength})
}

// settings reads and replaces the whole settings object. Only an unscoped
// owner may; a refused replacement changes nothing.
func (s *Server) settings(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if p.Role != "owner" || p.Scoped {
		problem(w, 403, "forbidden")
		return
	}
	switch r.Method {
	case "GET":
	case "PUT":
		v, ok := decodeSettings(w, r)
		if !ok {
			return
		}
		if _, e := s.gateway.UpdateSettings(v); e != nil {
			s.err(w, e)
			return
		}
	default:
		problem(w, 405, "method")
		return
	}
	write(w, 200, s.gateway.Settings())
}

// decodeSettings reads one settings object whose keys are spelled exactly as
// the object defines them, each once. Go's decoder matches keys without regard
// to case, which would let "Language" and "language" name the same field, so
// the keys are checked one by one. Every field is required.
func decodeSettings(w http.ResponseWriter, r *http.Request) (core.Settings, bool) {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return core.Settings{}, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		problem(w, 400, "invalid_input")
		return core.Settings{}, false
	}
	defer clear(raw)
	var v core.Settings
	d := json.NewDecoder(bytes.NewReader(raw))
	if e := settingsObject(d, map[string]any{
		"instanceName":      &v.InstanceName,
		"language":          &v.Language,
		"passwordMinLength": &v.PasswordMinLength,
		"appearance":        appearanceFields(&v.Appearance),
	}); e != nil {
		problem(w, 400, "invalid_input")
		return core.Settings{}, false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		problem(w, 400, "invalid_input")
		return core.Settings{}, false
	}
	return v, true
}

// appearanceFields describes the nested appearance object.
func appearanceFields(a *core.Appearance) map[string]any {
	return map[string]any{"theme": &a.Theme, "brand": &a.Brand}
}

// settingsObject reads one JSON object into the given fields. A field's value
// is decoded into its target; a nested object is described by another field
// map. An unknown, mis-spelled or repeated key, a missing field and a value of
// the wrong kind are all refused.
func settingsObject(d *json.Decoder, fields map[string]any) error {
	if token, e := d.Token(); e != nil || token != json.Delim('{') {
		return errSettingsShape
	}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok {
			return errSettingsShape
		}
		target, known := fields[key]
		if !known {
			return errSettingsShape
		}
		delete(fields, key)
		switch target := target.(type) {
		case map[string]any:
			e = settingsObject(d, target)
		default:
			e = d.Decode(target)
		}
		if e != nil {
			return errSettingsShape
		}
	}
	if token, e := d.Token(); e != nil || token != json.Delim('}') || len(fields) != 0 {
		return errSettingsShape
	}
	return nil
}
