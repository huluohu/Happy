package server

import (
	"fmt"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"time"
)

const loginIntentCookie = core.ManagementLoginIntentCookieName

type loginIntent struct {
	version uint64
	expires time.Time
}
type loginLeaseData struct {
	intent  string
	version uint64
}

// loginLease is a reserved intent plus what the sign-in asked for.
type loginLease struct {
	data     *loginLeaseData
	remember bool
}

func (loginLease) Format(s fmt.State, _ rune)     { io.WriteString(s, "[private login intent]") }
func (loginLeaseData) Format(s fmt.State, _ rune) { io.WriteString(s, "[private login intent]") }

func (s *Server) reserveLoginIntent(r *http.Request) (loginLease, bool) {
	cookie, e := r.Cookie(loginIntentCookie)
	if e != nil || len(cookie.Value) != 64 {
		return loginLease{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	intent, ok := s.loginIntents[cookie.Value]
	if !ok || !time.Now().Before(intent.expires) || intent.version == ^uint64(0) {
		return loginLease{}, false
	}
	s.revokeOIDCIntentLocked(cookie.Value)
	s.revokePasskeyIntentLocked(cookie.Value)
	s.revokeDeviceIntentLocked(cookie.Value)
	intent.version++
	s.loginIntents[cookie.Value] = intent
	return loginLease{data: &loginLeaseData{cookie.Value, intent.version}}, true
}

func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, p core.Principal, lease loginLease) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if lease.data == nil {
		problem(w, 401, "unauthorized")
		return false
	}
	intent, ok := s.loginIntents[lease.data.intent]
	if !ok || intent.version != lease.data.version || !now.Before(intent.expires) || s.gateway.CheckPrincipal(p) != nil {
		problem(w, 401, "unauthorized")
		return false
	}
	oldCookie, _ := r.Cookie(core.ManagementCookieName)
	remove := map[string]bool{}
	for id, value := range s.sessions {
		if !now.Before(value.expires) || s.sessionIntents[id] == lease.data.intent || (oldCookie != nil && oldCookie.Value == id) {
			remove[id] = true
		}
	}
	if len(s.sessions)-len(remove) >= 32 {
		problem(w, 429, "session_limit")
		return false
	}
	// The cookie lives as long as the session's limit; the server decides by
	// the sliding deadline whether it still counts.
	expires, maxAge := now.Add(core.SessionIdleWindow), int(core.SessionIdleWindow.Seconds())
	if p.IdentityEpoch != "" {
		replacements := make([]core.Principal, 0, len(remove))
		for id := range remove {
			replacements = append(replacements, s.sessions[id].principal)
		}
		var issued core.ManagementSession
		var e error
		if lease.remember {
			maxAge = int(core.RememberedSessionLimit.Seconds())
			issued, e = s.gateway.IssueRememberedManagementSession(p, replacements...)
		} else {
			maxAge = int(core.SessionLimit.Seconds())
			issued, e = s.gateway.IssueManagementSession(p, replacements...)
		}
		if e != nil {
			s.err(w, e)
			return false
		}
		expires = issued.ExpiresAt
	}
	for id := range remove {
		s.removeSessionLocked(id)
	}
	// Consumption is atomic with the new session; the same authentication result
	// cannot issue a second cookie or revive after a subsequent intent/logout.
	intent.version++
	s.loginIntents[lease.data.intent] = intent
	s.sessions[p.Session] = session{p, expires}
	s.sessionIntents[p.Session] = lease.data.intent
	http.SetCookie(w, &http.Cookie{Name: core.ManagementCookieName, Value: p.Session, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
	write(w, 200, map[string]bool{"ok": true})
	return true
}

func (s *Server) establishLoginIntent(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, intent := range s.loginIntents {
		if !now.Before(intent.expires) {
			delete(s.loginIntents, key)
		}
	}
	cookie, e := r.Cookie(loginIntentCookie)
	key := ""
	if e == nil {
		if _, ok := s.loginIntents[cookie.Value]; ok {
			key = cookie.Value
		}
	}
	if key == "" {
		if len(s.loginIntents) >= 128 {
			problem(w, 503, "login_unavailable")
			return false
		}
		var e error
		key, e = newSessionToken()
		if e != nil {
			problem(w, 503, "login_unavailable")
			return false
		}
		s.loginIntents[key] = loginIntent{expires: now.Add(5 * time.Minute)}
	}
	http.SetCookie(w, &http.Cookie{Name: loginIntentCookie, Value: key, Path: "/api", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: 300})
	return true
}

func (s *Server) invalidateLoginIntentLocked(key string) {
	if key == "" {
		return
	}
	s.revokeOIDCIntentLocked(key)
	s.revokePasskeyIntentLocked(key)
	s.revokeDeviceIntentLocked(key)
	delete(s.loginIntents, key)
	for id, intent := range s.sessionIntents {
		if intent == key {
			s.removeSessionLocked(id)
		}
	}
}
func (s *Server) logoutSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	cookie, _ := r.Cookie(core.ManagementCookieName)
	intent, _ := r.Cookie(loginIntentCookie)
	s.mu.Lock()
	if cookie != nil {
		key := s.sessionIntents[cookie.Value]
		s.invalidateLoginIntentLocked(key)
		s.removeSessionLocked(cookie.Value)
	}
	if intent != nil {
		s.invalidateLoginIntentLocked(intent.Value)
	}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: core.ManagementCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: loginIntentCookie, Value: "", Path: "/api", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	write(w, 200, map[string]bool{"ok": true})
}
