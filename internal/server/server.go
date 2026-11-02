package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"
)

type session struct {
	principal core.Principal
	expires   time.Time
}
type Server struct {
	loginIntents      map[string]loginIntent
	sessionIntents    map[string]string
	stampKey          [32]byte
	loginBuckets      map[string]int
	certificateBudget chan struct{}
	importBudget      chan struct{}
	gateway           *core.Gateway
	token, host       string
	mu                sync.Mutex
	sessions          map[string]session
	attempts          int
	window            time.Time
	static            http.Handler
}

func New(g *core.Gateway, token, host string, assets fs.FS) *Server {
	s := &Server{stampKey: newStampKey(), loginIntents: map[string]loginIntent{}, sessionIntents: map[string]string{}, loginBuckets: map[string]int{}, certificateBudget: make(chan struct{}, 1), importBudget: make(chan struct{}, 1), gateway: g, token: token, host: host, sessions: map[string]session{}, window: time.Now()}
	if assets != nil {
		s.static = http.FileServer(http.FS(assets))
	}
	return s
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, code string) {
	write(w, status, map[string]string{"code": code})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if _, ok := v.(*core.Spec); ok {
		return decodeFrontendTLS(w, r, v)
	}
	return decodeLimit(w, r, v, 64<<10)
}
func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		problem(w, 400, "invalid_input")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		problem(w, 400, "invalid_input")
		return false
	}
	return true
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if r.Host != s.host {
		problem(w, 403, "host_denied")
		return
	}
	if r.URL.Path == "/health/ready" {
		s.readiness(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.URL.Path == "/mcp" || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		if s.static == nil {
			http.NotFound(w, r)
			return
		}
		s.static.ServeHTTP(w, r)
		return
	}
	if r.Method != "GET" && r.Header.Get("Origin") != "http://"+s.host {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == "/api/logout" {
		s.logoutSession(w, r)
		return
	}
	if r.URL.Path == "/api/auth/mode" {
		s.authenticationMode(w, r)
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		s.login(w, r)
		return
	}
	p, ok := s.authenticate(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	if !s.trackedSessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	switch r.URL.Path {
	case "/api/http/tls", "/api/http/tls/material", "/api/http/tls/preview", "/api/http/tls/execute", "/api/http/tls/cancel", "/api/http/tls/receipt":
		s.frontendTLS(w, r, p)
	case "/api/account/sessions-selective-preview", "/api/account/sessions-selective-execute", "/api/account/sessions-selective-cancel", "/api/account/sessions-preview", "/api/account/sessions-execute", "/api/account/sessions-cancel", "/api/account/scope-preview", "/api/account/scope-execute", "/api/account/scope-cancel", "/api/account/credential-preview", "/api/account/credential-execute", "/api/account/credential-cancel", "/api/account/list", "/api/account/access-preview", "/api/account/access-execute", "/api/account/access-cancel", "/api/account/profile", "/api/account/profile-preview", "/api/account/profile-execute", "/api/account/profile-cancel":
		s.accountProfile(w, r, p)
	case "/api/account/sessions":
		s.listAccountSessions(w, r, p)
	case "/api/account/me":
		s.currentAccount(w, r, p)
	case "/api/ddns/fixture-preview", "/api/ddns/verify-fixture":
		s.ddnsFixture(w, r, p)
	case "/api/certificates/inspect":
		s.inspectCertificate(w, r, p)
	case "/api/certificates/preview", "/api/certificates/read", "/api/certificates/restore-preview", "/api/certificates/export":
		s.certificateInventory(w, r, p)
	case "/api/state":
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		state, e := s.gateway.PublicState(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, struct {
			core.State
			SessionStamp               string `json:"sessionStamp"`
			OwnerStamp                 string `json:"ownerStamp"`
			CanWrite                   bool   `json:"canWrite"`
			IdentityVersion            uint64 `json:"identityVersion"`
			CanEditProfile             bool   `json:"canEditProfile"`
			CanManageSchedules         bool   `json:"canManageSchedules"`
			CanManageAccessLog         bool   `json:"canManageAccessLog"`
			CanManageAccounts          bool   `json:"canManageAccounts"`
			CanConfigurePrivateNetwork bool   `json:"canConfigurePrivateNetwork"`
			CanConfigureBackendDNS     bool   `json:"canConfigureBackendDNS"`
			PrivateNetworkBlocked      bool   `json:"privateNetworkBlocked"`
		}{state, s.sessionStamp(p), s.ownerStamp(p), writeCapability(p), state.IdentityVersion, state.IdentityVersion > 0 && !state.WriteBlocked, state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, !state.WriteBlocked && p.Role == "owner" && !p.Scoped, state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, s.gateway.CanConfigurePrivateNetwork(p), state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, s.gateway.PrivateNetworkBlocked()})
	case "/api/stun/probe-preview", "/api/stun/probe-execute", "/api/stun/probe-result", "/api/stun/probe-cancel":
		s.stun(w, r, p)
	case "/api/schedules", "/api/schedules/preview", "/api/schedules/execute", "/api/schedules/cancel", "/api/schedules/receipt":
		s.schedules(w, r, p)
	case "/api/access-log/policy", "/api/access-log/query", "/api/access-log/preview", "/api/access-log/execute", "/api/access-log/cancel", "/api/access-log/receipt":
		s.accessLog(w, r, p)
	case "/api/audit/query":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var q core.AuditQuery
		if !decode(w, r, &q) {
			return
		}
		page, e := s.gateway.QueryAudit(p, q)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, page)
	case "/api/audit/export":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Query  core.AuditQuery `json:"query"`
			Locale string          `json:"locale"`
		}
		if !decode(w, r, &v) {
			return
		}
		artifact, e := s.gateway.ExportAudit(p, v.Query, v.Locale)
		if e != nil {
			s.err(w, e)
			return
		}
		w.Header().Set("Content-Type", artifact.ContentType)
		w.Header().Set("Content-Disposition", "attachment; filename=\""+artifact.Filename+"\"")
		w.WriteHeader(200)
		io.WriteString(w, artifact.Content)
	case "/api/ipdb/preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		select {
		case s.importBudget <- struct{}{}:
			defer func() { <-s.importBudget }()
		default:
			problem(w, 429, "ipdb_busy")
			return
		}
		var v struct {
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			Source   string `json:"source"`
			License  string `json:"license"`
			Data     []byte `json:"data"`
		}
		if !decodeLimit(w, r, &v, (16<<20)*4/3+65536) {
			return
		}
		plan, e := s.gateway.PreviewIPDatabase(p, v.Name, v.Source, v.License, v.Data, v.Priority)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/ipdb/restore-preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Name    string  `json:"name"`
			Version *uint64 `json:"version"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		plan, e := s.gateway.PreviewIPDBRestore(p, v.Name, *v.Version)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/ipdb/resolve":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Address string `json:"address"`
		}
		if !decode(w, r, &v) {
			return
		}
		result, e := s.gateway.QueryIPDatabases(p, v.Address)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, result)
	case "/api/ipdb/query":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Name    string `json:"name"`
			Address string `json:"address"`
		}
		if !decode(w, r, &v) {
			return
		}
		result, e := s.gateway.QueryIPDatabase(p, v.Name, v.Address)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, result)
	case "/api/preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var spec core.Spec
		if !decode(w, r, &spec) {
			return
		}
		if spec.Listen == s.host || spec.Target == s.host || spec.DDNS != nil && spec.DDNS.Endpoint == s.host {
			problem(w, 400, "management_target_denied")
			return
		}
		plan, e := s.gateway.Preview(p, spec)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/execute":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decode(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.Execute(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/cancel":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decode(w, r, &v) {
			return
		}
		if e := s.gateway.Cancel(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]string{"status": "cancelled"})
	case "/api/assistant":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Message string `json:"message"`
		}
		if !decode(w, r, &v) {
			return
		}
		if len(v.Message) > 4000 {
			problem(w, 400, "invalid_input")
			return
		}
		state, e := s.gateway.Snapshot(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]any{"adapter": "test-readonly", "writesAvailable": false, "cloudSending": false, "evidenceAt": time.Now().UTC(), "version": state.Version, "services": core.SummarizeServices(state.Services), "runtime": state.Runtime, "messageKey": "assistant_readonly"})
	default:
		problem(w, 404, "not_found")
	}
}
func (s *Server) authenticate(r *http.Request) (core.Principal, bool) {
	c, e := r.Cookie(core.ManagementCookieName)
	if e != nil {
		return core.Principal{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[c.Value]
	if !ok || time.Now().After(v.expires) {
		s.removeSessionLocked(c.Value)
		return core.Principal{}, false
	}
	if s.gateway.CheckPrincipal(v.principal) != nil {
		s.removeSessionLocked(c.Value)
		return core.Principal{}, false
	}
	return v.principal, true
}
func (s *Server) err(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 400
	switch code {
	case "unauthorized":
		status = 401
	case "forbidden", "approval_binding", "network_owner_required", "network_management_policy_required":
		status = 403
	case "network_change_requires_stop", "approval_family", "session_selection_conflict", "approval_consumed", "ddns_reconcile_required", "config_conflict", "identity_conflict", "idempotency_conflict":
		status = 409
	case "frontend_tls_busy", "stun_busy", "schedule_busy", "access_log_busy", "ddns_busy", "password_busy", "rate_limited", "intent_capacity", "session_capacity":
		status = 429
	case "schedule_blocked", "schedule_storage_unknown", "access_log_blocked", "access_log_unknown", "intent_key_exhausted", "storage_failed", "outcome_unknown", "recovery_required", "audit_busy", "audit_capacity":
		status = 503
	}
	problem(w, status, code)
}
