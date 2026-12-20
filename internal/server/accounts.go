package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"maps"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type accountInputData struct {
	selectionMode, sessionID                                                                              string
	operation, displayName, password, planID, key, targetID, role, username, newPassword, confirmPassword string
	confirm, disabled, scoped                                                                             bool
	serviceNames                                                                                          []string
}
type accountInput struct{ data *accountInputData }

func (accountInput) Format(s fmt.State, _ rune)     { io.WriteString(s, "[private account input]") }
func (accountInputData) Format(s fmt.State, _ rune) { io.WriteString(s, "[private account input]") }
func decodeAccountInput(w http.ResponseWriter, r *http.Request, mode string) (accountInput, bool) {
	invalid := func() (accountInput, bool) { problem(w, 400, "invalid_input"); return accountInput{}, false }
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return accountInput{}, false
	}
	limit := int64(4096)
	if mode == "credential-preview" || mode == "scope-preview" {
		limit = 16 << 10
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	defer clear(raw)
	expected := map[string]bool{"planId": false}
	if mode == "preview" {
		expected = map[string]bool{"operation": false, "displayName": false, "currentPassword": false}
	}
	if mode == "access-preview" {
		expected = map[string]bool{"operation": false, "targetId": false, "role": false, "disabled": false, "currentPassword": false}
	}
	if mode == "sessions-preview" {
		expected = map[string]bool{"operation": false, "targetId": false, "currentPassword": false}
	}
	if mode == "sessions-selective-preview" {
		expected = map[string]bool{"operation": false, "targetId": false, "mode": false, "sessionId": false, "currentPassword": false}
	}
	if mode == "scope-preview" {
		expected = map[string]bool{"operation": false, "targetId": false, "scoped": false, "serviceNames": false, "currentPassword": false}
	}
	if mode == "credential-preview" {
		expected = map[string]bool{"operation": false, "username": false, "displayName": false, "role": false, "scoped": false, "serviceNames": false, "disabled": false, "targetId": false, "currentPassword": false, "newPassword": false, "confirmPassword": false}
	}
	if mode == "execute" {
		expected = map[string]bool{"planId": false, "key": false, "confirm": false}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	out := accountInput{data: &accountInputData{}}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return invalid()
		}
		key, ok := token.(string)
		if !ok {
			return invalid()
		}
		seen, known := expected[key]
		if !known || seen {
			return invalid()
		}
		expected[key] = true
		value, e := d.Token()
		if e != nil {
			return invalid()
		}
		if key == "serviceNames" {
			if value != json.Delim('[') {
				return invalid()
			}
			out.data.serviceNames = []string{}
			for d.More() {
				token, err := d.Token()
				if err != nil {
					return invalid()
				}
				name, ok := token.(string)
				if !ok || len(name) > 48 || len(out.data.serviceNames) >= 128 {
					return invalid()
				}
				out.data.serviceNames = append(out.data.serviceNames, name)
			}
			if token, err := d.Token(); err != nil || token != json.Delim(']') {
				return invalid()
			}
			continue
		}
		if key == "confirm" || key == "disabled" || key == "scoped" {
			confirm, ok := value.(bool)
			if !ok {
				return invalid()
			}
			if key == "confirm" {
				out.data.confirm = confirm
			} else if key == "scoped" {
				out.data.scoped = confirm
			} else {
				out.data.disabled = confirm
			}
			continue
		}
		text, ok := value.(string)
		if !ok {
			return invalid()
		}
		switch key {
		case "mode":
			if text != "one" && text != "others" {
				return invalid()
			}
			out.data.selectionMode = text
		case "sessionId":
			if len(text) != 48 {
				return invalid()
			}
			out.data.sessionID = text
		case "username":
			if len(text) > 48 {
				return invalid()
			}
			out.data.username = text
		case "newPassword", "confirmPassword":
			if len(text) > 1024 {
				return invalid()
			}
			if key == "newPassword" {
				out.data.newPassword = text
			} else {
				out.data.confirmPassword = text
			}
		case "targetId":
			if len(text) != 64 {
				return invalid()
			}
			out.data.targetID = text
		case "role":
			if text != "owner" && text != "viewer" {
				return invalid()
			}
			out.data.role = text
		case "operation":
			if len(text) > 32 {
				return invalid()
			}
			out.data.operation = text
		case "displayName":
			if len(text) > 320 {
				return invalid()
			}
			out.data.displayName = text
		case "currentPassword":
			if len(text) > 1024 {
				return invalid()
			}
			out.data.password = text
		case "planId":
			if len(text) == 0 || len(text) > 64 {
				return invalid()
			}
			out.data.planID = text
		case "key":
			if len(text) > 128 {
				return invalid()
			}
			out.data.key = text
		}
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return invalid()
	}
	required := expected
	if mode == "sessions-selective-preview" {
		if out.data.operation != "sessions-selective" {
			return invalid()
		}
		required = map[string]bool{"operation": true, "targetId": true, "mode": true, "currentPassword": true}
		if out.data.selectionMode == "one" {
			required["sessionId"] = true
		}
		for key, seen := range expected {
			if seen != required[key] {
				return invalid()
			}
		}
	} else if mode == "credential-preview" {
		switch out.data.operation {
		case "create":
			required = map[string]bool{"operation": true, "username": true, "displayName": true, "role": true, "scoped": true, "serviceNames": true, "disabled": true, "currentPassword": true, "newPassword": true, "confirmPassword": true}
		case "password":
			required = map[string]bool{"operation": true, "targetId": true, "currentPassword": true, "newPassword": true, "confirmPassword": true}
		default:
			return invalid()
		}
		for key, seen := range expected {
			if seen != required[key] {
				return invalid()
			}
		}
	} else {
		for _, seen := range expected {
			if !seen {
				return invalid()
			}
		}
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	return out, true
}
func (s *Server) accountSessionLocked(r *http.Request, p core.Principal) bool {
	cookie, e := r.Cookie(core.ManagementCookieName)
	if e != nil {
		return false
	}
	current, ok := s.sessions[cookie.Value]
	if !ok || !time.Now().Before(current.expires) {
		return false
	}
	actual := current.principal
	return actual.Actor == p.Actor && actual.Session == p.Session && actual.Role == p.Role && actual.IdentityEpoch == p.IdentityEpoch && actual.AuthVersion == p.AuthVersion && actual.Scoped == p.Scoped && maps.Equal(actual.ServiceNames, p.ServiceNames) && s.gateway.CheckPrincipal(p) == nil
}
func (s *Server) accountProfile(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/account/list" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		list, e := s.gateway.ReadAccounts(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, list)
		return
	}
	admin := strings.HasPrefix(r.URL.Path, "/api/account/scope-") || strings.HasPrefix(r.URL.Path, "/api/account/access-") || strings.HasPrefix(r.URL.Path, "/api/account/credential-")
	if admin && (p.Role != "owner" || p.Scoped) {
		problem(w, 403, "forbidden")
		return
	}
	if r.URL.Path == "/api/account/profile" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		profile, e := s.gateway.ReadProfile(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, profile)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	family := strings.TrimPrefix(r.URL.Path, "/api/account/")
	for _, suffix := range []string{"-preview", "-execute", "-cancel"} {
		family = strings.TrimSuffix(family, suffix)
	}
	mode := "cancel"
	if r.URL.Path == "/api/account/sessions-selective-preview" {
		mode = "sessions-selective-preview"
	}
	if r.URL.Path == "/api/account/sessions-preview" {
		mode = "sessions-preview"
	}
	if r.URL.Path == "/api/account/scope-preview" {
		mode = "scope-preview"
	}
	if r.URL.Path == "/api/account/credential-preview" {
		mode = "credential-preview"
	}
	if r.URL.Path == "/api/account/access-preview" {
		mode = "access-preview"
	}
	if r.URL.Path == "/api/account/profile-preview" {
		mode = "preview"
	}
	if r.URL.Path == "/api/account/sessions-selective-execute" || r.URL.Path == "/api/account/profile-execute" || r.URL.Path == "/api/account/access-execute" || r.URL.Path == "/api/account/credential-execute" || r.URL.Path == "/api/account/scope-execute" || r.URL.Path == "/api/account/sessions-execute" {
		mode = "execute"
	}
	input, ok := decodeAccountInput(w, r, mode)
	if !ok {
		return
	}
	if mode == "sessions-selective-preview" || mode == "preview" || mode == "access-preview" || mode == "credential-preview" || mode == "scope-preview" || mode == "sessions-preview" {
		if (mode == "sessions-preview" && input.data.operation != "sessions") || (mode == "scope-preview" && input.data.operation != "scope") || (mode == "access-preview" && input.data.operation != "access") || (mode == "preview" && input.data.operation != "profile") {
			problem(w, 400, "invalid_input")
			return
		}
		if !s.reserveLoginAttempt(loginInput{kind: "local-account", username: p.Actor}, r.RemoteAddr) {
			problem(w, 429, "rate_limited")
			return
		}
		var plan core.AccountPlan
		var e error
		if mode == "sessions-selective-preview" {
			plan, e = s.gateway.PreviewSelectiveSessions(p, core.SessionRevokeDraft{TargetID: input.data.targetID, Mode: input.data.selectionMode, SessionID: input.data.sessionID}, input.data.password)
		} else if mode == "credential-preview" {
			if input.data.newPassword != input.data.confirmPassword {
				problem(w, 400, "password_confirmation")
				return
			}
			plan, e = s.gateway.PreviewAccountCredential(p, core.AccountDraft{Operation: input.data.operation, Username: input.data.username, DisplayName: input.data.displayName, TargetID: input.data.targetID, Role: input.data.role, Scoped: input.data.scoped, ServiceNames: input.data.serviceNames, Disabled: input.data.disabled}, input.data.password, input.data.newPassword)
		} else {
			plan, e = s.gateway.PreviewAccountChange(p, core.AccountDraft{Operation: input.data.operation, DisplayName: input.data.displayName, TargetID: input.data.targetID, Role: input.data.role, Disabled: input.data.disabled, Scoped: input.data.scoped, ServiceNames: input.data.serviceNames}, input.data.password)
		}
		s.mu.Lock()
		valid := s.accountSessionLocked(r, p)
		s.mu.Unlock()
		if !valid {
			s.gateway.RevokeAccountSession(p)
			problem(w, 401, "unauthorized")
			return
		}
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
		return
	}
	if mode == "execute" && !input.data.confirm {
		problem(w, 400, "confirmation_required")
		return
	}
	// Serialize the final live-session check and private atomic commit against
	// logout/replacement. No gateway callback acquires the server mutex.
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accountSessionLocked(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	if mode == "cancel" {
		if e := s.gateway.CancelAccountChangeInFamily(p, input.data.planID, family); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"ok": true})
		return
	}
	job, e := s.gateway.ExecuteAccountChangeInFamily(p, input.data.planID, input.data.key, family)
	if e != nil {
		s.err(w, e)
		return
	}
	for token, current := range s.sessions {
		if s.gateway.CheckPrincipal(current.principal) != nil {
			s.removeSessionLocked(token)
		}
	}
	write(w, 200, job)
}

// All removal paths erase outstanding, unexecuted account approvals as well.
// Already committed jobs remain in the authoritative durable receipt history.
func (s *Server) removeSessionLocked(id string) {
	if current, ok := s.sessions[id]; ok {
		if s.dsm != nil && s.dsm.active != nil && s.dsm.active.session == current.principal.Session {
			s.dsm.active.cancel()
		}
		for _, c := range s.regionalStorage {
			c.Disconnect(current.principal.Session)
		}
		s.official115Settings.disconnect(current.principal.Session)
		s.officialAlipanSettings.disconnect(current.principal.Session)
		if s.containerBaidu != nil {
			s.containerBaidu.detach(current.principal.Session)
		}
		s.gateway.RevokeAccountSession(current.principal)
	}
	delete(s.sessions, id)
	delete(s.sessionIntents, id)
}
