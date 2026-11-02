package server

import (
	"happy.local/happy/internal/core"
	"maps"
	"net/http"
	"time"
)

// This projects the actual authenticated identity and current RAM session.
// Capabilities expose only the delivered self-profile and unrestricted-owner
// access editor and enrolled self-service/all-session revocation.
func (s *Server) currentAccount(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	cookie, e := r.Cookie(core.ManagementCookieName)
	if e != nil {
		problem(w, 401, "unauthorized")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[cookie.Value]
	if !ok || !time.Now().Before(current.expires) || current.principal.Actor != p.Actor || current.principal.Session != p.Session || current.principal.Role != p.Role || current.principal.IdentityEpoch != p.IdentityEpoch || current.principal.AuthVersion != p.AuthVersion || current.principal.Scoped != p.Scoped || !maps.Equal(current.principal.ServiceNames, p.ServiceNames) {
		problem(w, 401, "unauthorized")
		return
	}
	if current.principal.Role != "owner" && current.principal.Role != "viewer" {
		problem(w, 403, "forbidden")
		return
	}
	profile, e := s.gateway.CurrentIdentity(p)
	if e != nil {
		problem(w, 401, "unauthorized")
		return
	}
	username := ""
	if profile.Kind == "local-account" {
		username = profile.Username
	}
	write(w, 200, map[string]any{
		"identity":     map[string]any{"label": profile.DisplayName, "username": username, "role": profile.Role, "kind": profile.Kind, "scoped": profile.Scoped},
		"session":      map[string]any{"expiresAt": current.expires, "stamp": s.sessionStamp(p), "ownerStamp": s.ownerStamp(p)},
		"capabilities": map[string]bool{"profileEdit": profile.Kind == "local-account", "accountsManage": profile.Kind == "local-account" && p.Role == "owner" && !p.Scoped, "sessionsManage": profile.Kind == "local-account"},
	})
}
