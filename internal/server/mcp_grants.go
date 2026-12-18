package server

import (
	"context"
	"crypto/sha256"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// ConfigureMCPNativeLocal is startup-only trusted wiring. The caller must verify
// native deployment policy (no container/network bind). HTTP can never enable it.
func (s *Server) ConfigureMCPNativeLocal(available bool) {
	host, _, e := net.SplitHostPort(s.host)
	s.mcpNativeLocalAvailable = available && e == nil && host == "127.0.0.1" && !s.requireTLS
}

// ConfigureMCPNativeOwnerOff permits a restrictive owner control on native
// loopback only. It does not enable any grant, TLS transport, or host policy.
func (s *Server) ConfigureMCPNativeOwnerOff(available bool) {
	host, _, e := net.SplitHostPort(s.host)
	s.mcpNativeOwnerOffAvailable = available && e == nil && (host == "127.0.0.1" || s.requireTLS && host == "localhost")
}

func (s *Server) nativeOwnerOffPermitted(r *http.Request, p core.Principal) bool {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if !s.mcpNativeOwnerOffAvailable || e != nil || host != "127.0.0.1" {
		return false
	}
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "Proxy-Authorization"} {
		if len(r.Header.Values(header)) != 0 {
			return false
		}
	}
	h := r.Header.Values("X-Happy-Session")
	o := r.Header.Values("X-Happy-Owner")
	return len(h) == 1 && h[0] != "" && s.trackedSessionMatches(r, p) &&
		len(o) == 1 && o[0] != "" && o[0] == s.ownerStamp(p)
}

func (s *Server) mcpAudience() string { return "http://" + s.host + "/api/mcp/read" }
func mcpBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		problem(w, 400, "invalid_input")
		return nil, false
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		problem(w, 415, "content_type")
		return nil, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return nil, false
	}
	return raw, true
}
func (s *Server) mcpError(w http.ResponseWriter, e error) {
	switch e.Error() {
	case "mcp_scope_denied":
		problem(w, 403, e.Error())
	case "mcp_receipt_missing", "mcp_grant_missing", "plan_missing":
		problem(w, 404, e.Error())
	case "mcp_busy":
		problem(w, 429, e.Error())
	case "mcp_unavailable", "mcp_capacity", "mcp_expired", "mcp_invalidated", "approval_binding", "config_conflict", "idempotency_conflict", "outcome_unknown", "audit_unavailable", "capacity", "storage_limit":
		problem(w, 409, e.Error())
	default:
		s.err(w, e)
	}
}
func (s *Server) serveMCPRead(w http.ResponseWriter, r *http.Request) {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if !s.mcpNativeLocalAvailable || e != nil || host != "127.0.0.1" || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Authorization")) != 1 {
		problem(w, 401, "unauthorized")
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || len(auth) != 7+64 {
		problem(w, 401, "unauthorized")
		return
	}
	// Admit before reading a possibly slow body and before any Gateway lock.
	digest := sha256.Sum256([]byte(auth[7:]))
	s.mcpReadMu.Lock()
	if s.mcpReadActive == nil {
		s.mcpReadActive = make(map[[32]byte]bool)
	}
	if s.mcpReadActive[digest] {
		s.mcpReadMu.Unlock()
		problem(w, 429, "mcp_busy")
		return
	}
	select {
	case s.mcpControls <- struct{}{}:
		s.mcpReadActive[digest] = true
	default:
		s.mcpReadMu.Unlock()
		problem(w, 429, "mcp_busy")
		return
	}
	s.mcpReadMu.Unlock()
	defer func() {
		s.mcpReadMu.Lock()
		delete(s.mcpReadActive, digest)
		<-s.mcpControls
		s.mcpReadMu.Unlock()
	}()
	// Native HTTP has a bounded ReadTimeout. Tighten the body's deadline where
	// ResponseController is supported; no detached body reader is created.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
	raw, ok := mcpBody(w, r)
	if !ok {
		return
	}
	var v struct{}
	if !scheduleRemovalJSON(raw, []string{}, false, &v) {
		problem(w, 400, "invalid_input")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	result, e := s.gateway.ReadMCPGrant(ctx, auth[7:], s.mcpAudience())
	if e != nil {
		if e.Error() == "mcp_busy" {
			problem(w, 429, "mcp_busy")
		} else {
			problem(w, 401, "unauthorized")
		}
		return
	}
	write(w, 200, result)
}
func (s *Server) serveMCPGrants(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if e := s.gateway.CheckMCPGrantOwner(p); e != nil {
		s.err(w, e)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if r.URL.Path == "/api/mcp/grants" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		result, e := s.gateway.ListMCPGrants(p)
		if e != nil {
			s.mcpError(w, e)
			return
		}
		result.Available = result.Available && s.mcpNativeLocalAvailable
		// Advertise owner control only in this exact local authenticated
		// context. Do not infer it from grant transport availability.
		result.OwnerOffAvailable = s.nativeOwnerOffPermitted(r, p)
		if !result.Available && result.Reason == "" {
			result.Reason = "mcp_native_local_required"
		}
		write(w, 200, result)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == "/api/mcp/grants/retire" {
		if !s.mcpNativeOwnerOffAvailable {
			problem(w, 409, "mcp_unavailable")
			return
		}
		if !s.nativeOwnerOffPermitted(r, p) {
			problem(w, 403, "owner_denied")
			return
		}
	}
	raw, ok := mcpBody(w, r)
	if !ok {
		return
	}
	var result any
	var e error
	switch r.URL.Path {
	case "/api/mcp/grants/retire":
		var v struct {
			Version uint64 `json:"version"`
			Confirm bool   `json:"confirm"`
		}
		if !scheduleRemovalJSON(raw, []string{"version", "confirm"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		e = s.gateway.RetireNativeMCPAsOwner(p, v.Version)
		result = struct {
			Mode string `json:"mode"`
		}{"off"}
	case "/api/mcp/grants/preview":
		var v core.MCPGrantRequest
		if !scheduleRemovalJSON(raw, []string{"version", "names", "ttlSeconds"}, false, &v) &&
			(!scheduleRemovalJSON(raw, []string{"version", "names", "ttlSeconds", "sourceGrantId"}, false, &v) ||
				!core.ValidMCPSourceGrantID(v.SourceGrantID)) {
			problem(w, 400, "invalid_input")
			return
		}
		if !s.mcpNativeLocalAvailable {
			problem(w, 409, "mcp_unavailable")
			return
		}
		result, e = s.gateway.PreviewMCPGrant(p, v, s.mcpAudience())
	case "/api/mcp/grants/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId", "key", "confirm"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		if !s.mcpNativeLocalAvailable {
			problem(w, 409, "mcp_unavailable")
			return
		}
		out, err := s.gateway.ExecuteMCPGrant(p, v.PlanID, v.Key, s.mcpAudience())
		if err != nil {
			s.mcpError(w, err)
			return
		}
		type credential struct {
			Version  int    `json:"version"`
			Endpoint string `json:"endpoint"`
			Token    string `json:"token"`
		}
		var secret *credential
		if token := out.Secret.Take(); token != "" {
			secret = &credential{Version: 1, Endpoint: s.mcpAudience(), Token: token}
		}
		write(w, 200, struct {
			Receipt    core.MCPGrantReceipt `json:"receipt"`
			Credential *credential          `json:"credential"`
		}{out.Receipt, secret})
		return
	case "/api/mcp/grants/receipt":
		var v struct {
			PlanID string `json:"planId"`
			Key    string `json:"key"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId", "key"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		result, e = s.gateway.MCPGrantReceipt(p, v.PlanID, v.Key)
	case "/api/mcp/grants/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelMCPGrant(p, v.PlanID)
		result = map[string]bool{"previewCancelled": true}
	case "/api/mcp/grants/revoke":
		var v struct {
			GrantID string `json:"grantId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !scheduleRemovalJSON(raw, []string{"grantId", "key", "confirm"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		result, e = s.gateway.RevokeMCPGrant(p, v.GrantID, v.Key)
	default:
		problem(w, 404, "not_found")
		return
	}
	if e != nil {
		s.mcpError(w, e)
		return
	}
	write(w, 200, result)
}
