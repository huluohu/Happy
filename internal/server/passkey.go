package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"happy.local/happy/internal/passkey"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

type passkeyLoginIntent struct {
	lease   loginLease
	binding string
	expires time.Time
}

func (s *Server) passkeyBinding(lease loginLease) string {
	if lease.data == nil {
		return ""
	}
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("passkey-browser-v1:" + s.oidcBinding(lease)))
	return hex.EncodeToString(mac.Sum(nil))
}
func (s *Server) passkeySessionBinding(p core.Principal) string {
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("passkey-current-session-v1:" + p.Session + ":" + s.sessionStamp(p)))
	return hex.EncodeToString(mac.Sum(nil))
}
func (s *Server) revokePasskeyIntentLocked(key string) {
	for id, p := range s.passkeyLogins {
		if p.lease.data != nil && p.lease.data.intent == key || !time.Now().Before(p.expires) {
			s.gateway.CancelPasskeyAttempt(id, p.binding)
			delete(s.passkeyLogins, id)
		}
	}
}
func (s *Server) recordPasskeyLogin(id string, lease loginLease, binding string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.loginLeaseLiveLocked(lease, now) {
		return false
	}
	for key, p := range s.passkeyLogins {
		if !now.Before(p.expires) || !s.loginLeaseLiveLocked(p.lease, now) {
			s.gateway.CancelPasskeyAttempt(key, p.binding)
			delete(s.passkeyLogins, key)
		}
	}
	if len(s.passkeyLogins) >= 64 {
		return false
	}
	if s.passkeyLogins == nil {
		s.passkeyLogins = map[string]passkeyLoginIntent{}
	}
	expires := now.Add(2 * time.Minute)
	if intent := s.loginIntents[lease.data.intent]; intent.expires.Before(expires) {
		expires = intent.expires
	}
	s.passkeyLogins[id] = passkeyLoginIntent{lease, binding, expires}
	return true
}
func (s *Server) takePasskeyLogin(r *http.Request, id string) (passkeyLoginIntent, bool) {
	cookies := r.CookiesNamed(loginIntentCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 64 {
		return passkeyLoginIntent{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.passkeyLogins[id]
	if !ok || p.lease.data == nil || p.lease.data.intent != cookies[0].Value {
		return p, false
	}
	delete(s.passkeyLogins, id)
	now := time.Now()
	if !now.Before(p.expires) || !s.loginLeaseLiveLocked(p.lease, now) {
		s.gateway.CancelPasskeyAttempt(id, p.binding)
		return p, false
	}
	return p, true
}

// The early route preserves all normal security headers and duplicates the
// original Host/authentication/CSRF/bounded ingress gates. No proxy header can
// turn a plaintext management connection into a secure WebAuthn origin.
func (s *Server) servePasskey(w http.ResponseWriter, r *http.Request) {
	origin := s.gateway.PasskeyOrigin()
	u, e := url.Parse(origin)
	if e != nil || origin == "" || r.Host != s.host || r.Host != u.Host || u.Scheme == "https" && r.TLS == nil || u.Scheme == "http" && (r.TLS != nil || u.Hostname() != "localhost") {
		problem(w, 403, "passkey_transport_denied")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.EscapedPath() != r.URL.Path {
		problem(w, 400, "passkey_invalid")
		return
	}
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) > 1 || len(values) == 1 && values[0] != "same-origin" && values[0] != "none" {
		problem(w, 403, "origin_denied")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != origin || r.Method != "GET" && (len(origins) != 1 || origins[0] != origin) {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == "/api/passkey/mode" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 {
			problem(w, 400, "passkey_invalid")
			return
		}
		available := s.gateway.AuthenticationMode() == "local-account"
		if available && !s.establishLoginIntent(w, r) {
			return
		}
		write(w, 200, map[string]bool{"available": available})
		return
	}
	if r.Method != "POST" && r.URL.Path != "/api/passkey/devices" {
		problem(w, 405, "method")
		return
	}
	select {
	case s.passkeyControls <- struct{}{}:
		defer func() { <-s.passkeyControls }()
	default:
		problem(w, 429, "passkey_busy")
		return
	}
	bound := time.Now().Add(8 * time.Second)
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(bound)
	_ = rc.SetWriteDeadline(bound)
	defer rc.SetReadDeadline(time.Time{})
	defer rc.SetWriteDeadline(time.Time{})
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetReadDeadline(time.Now())
		if r.Body != nil {
			_ = r.Body.Close()
		}
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	switch r.URL.Path {
	case "/api/passkey/login-begin":
		var v struct {
			Username string `json:"username"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		if len(v.Username) > 48 || len(r.CookiesNamed(loginIntentCookie)) != 1 {
			problem(w, 401, "unauthorized")
			return
		}
		if !s.reserveLoginAttempt(loginInput{kind: "local-account", username: "passkey:" + v.Username}, r.RemoteAddr) {
			problem(w, 429, "rate_limited")
			return
		}
		lease, ok := s.reserveLoginIntent(r)
		if !ok {
			problem(w, 401, "unauthorized")
			return
		}
		binding := s.passkeyBinding(lease)
		a, e := s.gateway.BeginPasskeyLogin(ctx, v.Username, binding)
		if e != nil {
			problem(w, 401, "unauthorized")
			return
		}
		if !s.recordPasskeyLogin(a.ID, lease, binding) {
			s.gateway.CancelPasskeyAttempt(a.ID, binding)
			problem(w, 401, "unauthorized")
			return
		}
		write(w, 200, a)
		return
	case "/api/passkey/login-finish", "/api/passkey/login-cancel":
		var v struct {
			AttemptID string          `json:"attemptId"`
			Response  json.RawMessage `json:"response,omitempty"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		pending, ok := s.takePasskeyLogin(r, v.AttemptID)
		if !ok {
			problem(w, 401, "unauthorized")
			return
		}
		defer s.gateway.CancelPasskeyAttempt(v.AttemptID, pending.binding)
		if r.URL.Path == "/api/passkey/login-cancel" {
			if len(v.Response) != 0 {
				problem(w, 400, "passkey_invalid")
				return
			}
			write(w, 200, map[string]bool{"cancelled": true})
			return
		}
		if len(v.Response) == 0 {
			problem(w, 400, "passkey_invalid")
			return
		}
		sessionID, e := newSessionToken()
		if e != nil {
			problem(w, 503, "session_unavailable")
			return
		}
		p, e := s.gateway.FinishPasskeyLogin(ctx, v.AttemptID, pending.binding, v.Response, sessionID)
		if e != nil {
			problem(w, 401, "unauthorized")
			return
		}
		if !s.issueSession(w, r, p, pending.lease) {
			s.gateway.RevokeAccountSession(p)
		}
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	if r.URL.Path == "/api/passkey/devices" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 {
			problem(w, 400, "passkey_invalid")
			return
		}
		v, e := s.gateway.ReadPasskeys(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	switch r.URL.Path {
	case "/api/passkey/enroll-begin":
		var v struct {
			CurrentPassword string `json:"currentPassword"`
			Label           string `json:"label"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		if !s.reserveLoginAttempt(loginInput{kind: "local-account", username: "passkey-reauth:" + s.ownerStamp(p)}, r.RemoteAddr) {
			problem(w, 429, "rate_limited")
			return
		}
		vout, e := s.gateway.BeginPasskeyEnrollment(ctx, p, v.CurrentPassword, v.Label, s.passkeySessionBinding(p))
		v.CurrentPassword = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, vout)
	case "/api/passkey/enroll-preview":
		var v struct {
			AttemptID string          `json:"attemptId"`
			Response  json.RawMessage `json:"response"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		plan, e := s.gateway.PreviewPasskeyEnrollment(ctx, p, v.AttemptID, s.passkeySessionBinding(p), v.Response)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/passkey/enroll-cancel":
		var v struct {
			AttemptID string `json:"attemptId"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		s.gateway.CancelPasskeyAttempt(v.AttemptID, s.passkeySessionBinding(p))
		write(w, 200, map[string]bool{"cancelled": true})
	case "/api/passkey/delete-preview":
		var v struct {
			DeviceID        string `json:"deviceId"`
			CurrentPassword string `json:"currentPassword"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		if !s.reserveLoginAttempt(loginInput{kind: "local-account", username: "passkey-reauth:" + s.ownerStamp(p)}, r.RemoteAddr) {
			problem(w, 429, "rate_limited")
			return
		}
		plan, e := s.gateway.PreviewPasskeyDeletion(p, v.DeviceID, v.CurrentPassword)
		v.CurrentPassword = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/passkey/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.ExecutePasskeyChange(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		job.Key = ""
		write(w, 200, job)
	case "/api/passkey/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		if e := s.gateway.CancelPasskeyChange(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"cancelled": true})
	case "/api/passkey/receipt":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodePasskey(w, r, &v) {
			return
		}
		job, e := s.gateway.PasskeyReceipt(p, v.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	default:
		problem(w, 404, "not_found")
	}
}
func decodePasskey(w http.ResponseWriter, r *http.Request, out any) bool {
	media := r.Header.Values("Content-Type")
	if len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) || len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Trailer")) > 0 || len(r.Trailer) > 0 {
		problem(w, 415, "content_type")
		return false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, passkey.MaxResponseBytes+4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		problem(w, 400, "passkey_invalid")
		return false
	}
	defer clear(raw)
	invalid := func() bool { problem(w, 400, "passkey_invalid"); return false }
	t := reflect.TypeOf(out).Elem()
	fields, required := map[string]reflect.Type{}, map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		tag := strings.Split(t.Field(i).Tag.Get("json"), ",")
		fields[tag[0]] = t.Field(i).Type
		required[tag[0]] = len(tag) == 1
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return invalid()
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		typ, known := fields[key]
		if e != nil || !ok || !known || seen[key] {
			return invalid()
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return invalid()
		}
		if typ == reflect.TypeFor[json.RawMessage]() {
			if len(value) > passkey.MaxResponseBytes || len(value) < 2 || value[0] != '{' {
				return invalid()
			}
		} else if typ.Kind() == reflect.String {
			var v string
			if json.Unmarshal(value, &v) != nil || len(v) > 1024 {
				return invalid()
			}
		} else if typ.Kind() == reflect.Bool {
			var v bool
			if json.Unmarshal(value, &v) != nil {
				return invalid()
			}
		} else {
			return invalid()
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') {
		return invalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	for key, needed := range required {
		if needed && !seen[key] {
			return invalid()
		}
	}
	if json.Unmarshal(raw, out) != nil {
		return invalid()
	}
	return true
}
