package server

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/terminalmanager"
	"io"
	"mime"
	"net/http"
	"time"
)

var terminalUnauthorized = errors.New("unauthorized")

func terminalProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "closed":
		status = 401
	case "forbidden":
		status = 403
	case "plan_missing":
		status = 404
	case "terminal_invalid", "invalid_key", "invalid_input":
		status = 400
	case "capacity":
		status = 429
	case "approval_binding", "approval_expired", "config_conflict", "idempotency_conflict", "terminal_ticket_exists", "terminal_ticket_invalid":
		status = 409
	case "outcome_unknown", "recovery_required":
		status = 503
	default:
		status = 503
		code = "terminal_unavailable"
	}
	dlnaProblem(w, status, code)
}

// Browser WebSocket cannot set custom HTTP headers. Its first protected frame
// carries the one-use ticket minted by a stamped POST and bound to this exact
// cookie's core principal. No authority comes from an unstamped cookie alone.
func (s *Server) terminalSocketPrincipal(r *http.Request) (core.Principal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var cookie *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == core.ManagementCookieName {
			if cookie != nil {
				return core.Principal{}, false
			}
			cookie = c
		}
	}
	if cookie == nil {
		return core.Principal{}, false
	}
	value, ok := s.sessions[cookie.Value]
	if !ok || !time.Now().Before(value.expires) {
		s.removeSessionLocked(cookie.Value)
		return core.Principal{}, false
	}
	if s.gateway.CheckPrincipal(value.principal) != nil {
		return core.Principal{}, false
	}
	return value.principal, true
}
func (s *Server) terminalManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	if r.TLS == nil || r.Host != s.host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		dlnaProblem(w, 403, "terminal_transport_denied")
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	if r.URL.Path == "/api/terminal/connect" {
		if r.Method != "GET" {
			dlnaProblem(w, 405, "method")
			return
		}
		select {
		case s.terminalSockets <- struct{}{}:
			defer func() { <-s.terminalSockets }()
		default:
			dlnaProblem(w, 429, "terminal_busy")
			return
		}
		if _, ok := s.terminalSocketPrincipal(r); !ok {
			dlnaProblem(w, 401, "unauthorized")
			return
		}
		terminalmanager.Bridge(w, r, s.origin, func(ctx context.Context, ticket string) (*terminalmanager.Session, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			p, ok := s.terminalSocketPrincipal(r)
			if !ok {
				return nil, terminalUnauthorized
			}
			return s.gateway.AttachTerminal(p, ticket)
		})
		return
	}
	select {
	case s.terminalControls <- struct{}{}:
		defer func() { <-s.terminalControls }()
	default:
		dlnaProblem(w, 429, "terminal_busy")
		return
	}
	switch r.URL.Path {
	case "/api/terminal/status", "/api/terminal/preview", "/api/terminal/execute", "/api/terminal/cancel", "/api/terminal/receipt", "/api/terminal/ticket":
	default:
		dlnaProblem(w, 404, "not_found")
		return
	}
	if r.Method != "POST" {
		dlnaProblem(w, 405, "method")
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		dlnaProblem(w, 401, "unauthorized")
		return
	}
	if values := r.Header.Values("X-Happy-Owner"); len(values) != 1 || values[0] != s.ownerStamp(p) {
		dlnaProblem(w, 403, "owner_denied")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		dlnaProblem(w, 415, "content_type")
		return
	}
	if len(r.Header.Values("Range")) > 0 || len(r.Header.Values("Content-Range")) > 0 {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(8 * time.Second))
	_ = control.SetWriteDeadline(time.Now().Add(8 * time.Second))
	defer func() { _ = control.SetReadDeadline(time.Time{}); _ = control.SetWriteDeadline(time.Time{}) }()
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	defer clear(raw)
	if e != nil || len(r.Trailer) > 0 || ctx.Err() != nil {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	var value any
	switch r.URL.Path {
	case "/api/terminal/status":
		var command struct{}
		if dlnaCommand(raw, nil, nil, &command) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.TerminalStatus(p)
	case "/api/terminal/preview":
		var d core.TerminalDraft
		if json.Unmarshal(raw, &d) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewTerminal(p, d)
	case "/api/terminal/execute":
		var v struct {
			PlanID, Digest, Key string
			Confirm             bool
		}
		keys := []string{"planId", "digest", "key", "confirm"}
		if dlnaCommand(raw, keys, keys, &v) != nil || !v.Confirm {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.ExecuteTerminal(p, v.PlanID, v.Digest, v.Key)
	case "/api/terminal/cancel":
		var v struct{ PlanID string }
		keys := []string{"planId"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelTerminal(p, v.PlanID)
		value = map[string]string{"status": "cancelled"}
	case "/api/terminal/receipt":
		var v struct{ PlanID, Digest string }
		keys := []string{"planId", "digest"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.TerminalReceipt(p, v.PlanID, v.Digest)
	case "/api/terminal/ticket":
		var v struct{ SessionID string }
		keys := []string{"sessionId"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.IssueTerminalTicket(p, v.SessionID)
	}
	if e != nil {
		terminalProblem(w, e)
		return
	}
	dlnaJSON(w, 200, value)
}
