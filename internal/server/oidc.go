package server

import (
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/oidcauth"
	"net/http"
	"net/netip"
	"time"
)

// Public entry points never accept an account, role or caller-selected provider
// proof. The server's pending state chooses the approved provider and browser.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/oidc/providers" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		write(w, 200, s.gateway.OIDCLoginProviders())
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/oidc/begin":
		var v struct {
			ProviderID string `json:"providerId"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		valid := false
		for _, p := range s.gateway.OIDCLoginProviders() {
			if p.ProviderID == v.ProviderID && p.RedirectURI == s.origin+"/api/oidc/callback" {
				valid = true
				break
			}
		}
		if !valid || len(r.CookiesNamed(loginIntentCookie)) != 1 {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		if !s.reserveLoginAttempt(loginInput{kind: "local-account", username: "oidc:" + v.ProviderID}, r.RemoteAddr) {
			problem(w, 429, "rate_limited")
			return
		}
		lease, ok := s.reserveLoginIntent(r)
		if !ok {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		binding := s.oidcBinding(lease)
		auth, e := s.gateway.BeginOIDC(r.Context(), v.ProviderID, binding)
		if e != nil {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		if !s.recordOIDCLogin(auth.State, v.ProviderID, lease, auth.ExpiresAt) {
			s.gateway.CancelOIDCLogin(v.ProviderID, binding, auth.State)
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		write(w, 200, auth)
	case "/api/oidc/complete":
		var v struct {
			State  string `json:"state"`
			Code   string `json:"code"`
			Issuer string `json:"issuer"`
			Error  string `json:"error"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		if len(v.State) == 0 || len(v.State) > 512 || len(v.Code) > 8192 || len(v.Issuer) > 2048 || len(v.Error) > 128 || (v.Code == "") == (v.Error == "") {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		pending, ok := s.takeOIDCLogin(r, v.State)
		if !ok {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		defer s.gateway.CancelOIDCLogin(pending.provider, pending.binding, v.State)
		id, e := newSessionToken()
		if e != nil {
			problem(w, 503, "session_unavailable")
			return
		}
		p, e := s.gateway.CompleteOIDC(r.Context(), pending.provider, pending.binding, id, oidcauth.Callback{State: v.State, Code: v.Code, Issuer: v.Issuer, Error: v.Error})
		if e != nil {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		if !s.issueSession(w, r, p, pending.lease) {
			s.gateway.RevokeAccountSession(p)
		}
	case "/api/oidc/cancel":
		var v struct {
			State string `json:"state"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		pending, ok := s.takeOIDCLogin(r, v.State)
		if !ok {
			problem(w, 401, "oidc_authentication_failed")
			return
		}
		s.gateway.CancelOIDCLogin(pending.provider, pending.binding, v.State)
		write(w, 200, map[string]bool{"cancelled": true})
	default:
		problem(w, 404, "not_found")
	}
}
func (s *Server) oidcManagement(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/oidc/configuration" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		out, e := s.gateway.ReadOIDCConfiguration(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/oidc/provider-preview":
		var v struct {
			Config          oidcauth.Config     `json:"config"`
			Pins            map[string][]string `json:"pins"`
			Enabled         bool                `json:"enabled"`
			CurrentPassword string              `json:"currentPassword"`
		}
		if !decodeOIDCInput(w, r, &v) {
			return
		}
		if v.Config.RedirectURI != s.origin+"/api/oidc/callback" {
			problem(w, 400, "oidc_redirect_invalid")
			return
		}
		pins := map[string][]netip.Addr{}
		for endpoint, values := range v.Pins {
			for _, raw := range values {
				ip, e := netip.ParseAddr(raw)
				if e != nil {
					problem(w, 400, "oidc_invalid")
					return
				}
				pins[endpoint] = append(pins[endpoint], ip)
			}
		}
		plan, e := s.gateway.PreviewOIDCProvider(p, core.OIDCProviderDraft{Config: v.Config, Pins: pins, Enabled: v.Enabled}, v.CurrentPassword)
		v.CurrentPassword = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/oidc/mapping-preview":
		var v struct {
			ProviderID      string `json:"providerId"`
			Subject         string `json:"subject"`
			AccountID       string `json:"accountId"`
			Revoke          bool   `json:"revoke"`
			CurrentPassword string `json:"currentPassword"`
		}
		if !decodeOIDCInput(w, r, &v) {
			return
		}
		plan, e := s.gateway.PreviewOIDCMapping(p, core.OIDCMappingDraft{ProviderID: v.ProviderID, Subject: v.Subject, AccountID: v.AccountID, Revoke: v.Revoke}, v.CurrentPassword)
		v.CurrentPassword = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/oidc/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.ExecuteOIDCChange(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/oidc/cancel-change":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		if e := s.gateway.CancelOIDCChange(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"cancelled": true})
	default:
		problem(w, 404, "not_found")
	}
}

// Retire the protocol transaction before changing the browser intent version.
// Call while holding Server.mu, matching the existing server→Gateway order.
func (s *Server) revokeOIDCIntentLocked(key string) {
	intent, ok := s.loginIntents[key]
	if !ok {
		return
	}
	if s.gateway != nil {
		s.gateway.InvalidateOIDCBrowser(s.oidcBinding(loginLease{&loginLeaseData{key, intent.version}}))
	}
	for state, p := range s.oidcLogins {
		if p.lease.data != nil && p.lease.data.intent == key || !time.Now().Before(p.expires) {
			delete(s.oidcLogins, state)
		}
	}
}
