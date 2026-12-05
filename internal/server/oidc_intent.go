package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"
)

type oidcLoginIntent struct {
	provider, binding string
	lease             loginLease
	expires           time.Time
}

func (s *Server) oidcBinding(lease loginLease) string {
	if lease.data == nil {
		return ""
	}
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("oidc-browser-v1:" + lease.data.intent + ":" + strconv.FormatUint(lease.data.version, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}
func (s *Server) loginLeaseLiveLocked(lease loginLease, now time.Time) bool {
	if lease.data == nil {
		return false
	}
	v, ok := s.loginIntents[lease.data.intent]
	return ok && v.version == lease.data.version && now.Before(v.expires)
}
func (s *Server) recordOIDCLogin(state, provider string, lease loginLease, expires time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if state == "" || len(state) > 512 || provider == "" || !s.loginLeaseLiveLocked(lease, now) || !now.Before(expires) {
		return false
	}
	if s.oidcLogins == nil {
		s.oidcLogins = map[string]oidcLoginIntent{}
	}
	for key, p := range s.oidcLogins {
		if !now.Before(p.expires) || !s.loginLeaseLiveLocked(p.lease, now) {
			delete(s.oidcLogins, key)
		}
	}
	if _, exists := s.oidcLogins[state]; exists || len(s.oidcLogins) >= 128 {
		return false
	}
	if intentExpiry := s.loginIntents[lease.data.intent].expires; expires.After(intentExpiry) {
		expires = intentExpiry
	}
	s.oidcLogins[state] = oidcLoginIntent{provider: provider, binding: s.oidcBinding(lease), lease: lease, expires: expires}
	return true
}

// A mismatched browser cannot consume a legitimate pending login. Once the
// correct browser claims it, all results (including provider failures) consume
// it exactly once. issueSession rechecks the lease after network verification.
func (s *Server) takeOIDCLogin(r *http.Request, state string) (oidcLoginIntent, bool) {
	cookies := r.CookiesNamed(loginIntentCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 64 {
		return oidcLoginIntent{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.oidcLogins[state]
	if !ok || pending.lease.data == nil || pending.lease.data.intent != cookies[0].Value {
		return oidcLoginIntent{}, false
	}
	delete(s.oidcLogins, state)
	now := time.Now()
	if !now.Before(pending.expires) || !s.loginLeaseLiveLocked(pending.lease, now) {
		return oidcLoginIntent{}, false
	}
	return pending, true
}
