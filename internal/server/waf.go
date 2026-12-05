package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"happy.local/happy/internal/waf"
	"io"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Policy owns its deeper, exact wire format (64 rules, 8 exceptions). Other
// command fields use the existing sensitive-operation exact decoder contract.
func decodeWAF(w http.ResponseWriter, r *http.Request, out any) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil {
		problem(w, 400, "invalid_input")
		return false
	}
	defer clear(raw)
	typ := reflect.TypeOf(out)
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || typ == nil || typ.Kind() != reflect.Pointer {
		problem(w, 400, "invalid_input")
		return false
	}
	// Decode the command envelope exactly without case folding or duplicate names.
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		problem(w, 400, "invalid_input")
		return false
	}
	fields := map[string]reflect.Type{}
	for i := 0; i < typ.Elem().NumField(); i++ {
		f := typ.Elem().Field(i)
		fields[strings.Split(f.Tag.Get("json"), ",")[0]] = f.Type
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			break
		}
		name, ok := tok.(string)
		ft, known := fields[name]
		if !ok || !known || seen[name] {
			e = io.ErrUnexpectedEOF
			break
		}
		seen[name] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			break
		}
		valid := false
		if ft == reflect.TypeFor[waf.Policy]() {
			var p waf.Policy
			valid = json.Unmarshal(value, &p) == nil
		} else {
			valid = exactFrontendValue(value, ft, 0)
		}
		clear(value)
		if !valid {
			e = io.ErrUnexpectedEOF
			break
		}
	}
	if e == nil {
		tok, e = d.Token()
		if tok != json.Delim('}') {
			e = io.ErrUnexpectedEOF
		}
	}
	if e == nil {
		var tail any
		if d.Decode(&tail) != io.EOF {
			e = io.ErrUnexpectedEOF
		}
	}
	if e != nil || json.Unmarshal(raw, out) != nil {
		problem(w, 400, "invalid_input")
		return false
	}
	return true
}
func (s *Server) waf(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/http/waf" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		q := r.URL.Query()["service"]
		if len(q) != 1 || len(r.URL.Query()) != 1 {
			problem(w, 400, "invalid_input")
			return
		}
		state, e := s.gateway.ReadWAF(p, q[0])
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, state)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/http/waf/stage":
		var d core.WAFStageDraft
		if !decodeWAF(w, r, &d) {
			return
		}
		v, e := s.gateway.StageWAF(r.Context(), p, d)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
	case "/api/http/waf/preview":
		var d core.WAFDraft
		if !decodeWAF(w, r, &d) {
			return
		}
		v, e := s.gateway.PreviewWAF(r.Context(), p, d)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
	case "/api/http/waf/execute":
		var d struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeWAF(w, r, &d) {
			return
		}
		if !d.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		v, e := s.gateway.ExecuteWAF(p, d.PlanID, d.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
	case "/api/http/waf/cancel":
		var d struct {
			PlanID string `json:"planId"`
		}
		if !decodeWAF(w, r, &d) {
			return
		}
		if e := s.gateway.CancelWAF(p, d.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"previewCancelled": true})
	case "/api/http/waf/receipt":
		var d struct {
			JobID string `json:"jobId"`
		}
		if !decodeWAF(w, r, &d) {
			return
		}
		v, e := s.gateway.ReadWAFReceipt(p, d.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
	default:
		problem(w, 404, "not_found")
	}
}
