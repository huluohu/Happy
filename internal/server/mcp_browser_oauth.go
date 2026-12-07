package server

import (
	"context"
	"io"
	"net/http"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/mcpcatalog"
)

const mcpExternalOAuthRoute = mcpExternalPath + "/oauth"

type mcpBrowserOAuthIntent struct {
	id       string
	identity davRegistryIdentity
	digest   [32]byte
	expiry   time.Time
	flow     *core.ExternalMCPBrowserOAuth
}

func mcpBrowserOAuthPath(path string) bool {
	switch path {
	case mcpExternalOAuthRoute + "/preview", mcpExternalOAuthRoute + "/start", mcpExternalOAuthRoute + "/status",
		mcpExternalOAuthRoute + "/finish", mcpExternalOAuthRoute + "/cancel", mcpcatalog.BrowserOAuthCallbackPath:
		return true
	}
	return false
}

func (s *Server) serveMCPBrowserOAuth(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	callback := r.URL.Path == mcpcatalog.BrowserOAuthCallbackPath
	if !s.requireTLS || r.TLS == nil || r.Host != s.host || r.URL.RawPath != "" || r.URL.ForceQuery ||
		((!callback && r.URL.RawQuery != "") || (callback && (len(r.URL.RawQuery) > 8192 || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0))) {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	if s.mcpExternal == nil {
		fileServerProblem(w, 404, "mcp_external_not_enabled")
		return
	}
	if callback {
		select {
		case s.mcpExternalSlot <- struct{}{}:
			defer func() { <-s.mcpExternalSlot }()
		default:
			fileServerProblem(w, 429, "mcp_external_busy")
			return
		}
		in := s.mcpBrowserOAuth
		if in == nil || in.flow == nil || !time.Now().Before(in.expiry) || in.flow.StageCallback(r.URL.RawQuery) != nil {
			fileServerProblem(w, 409, "mcp_external_oauth_unconfirmed")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "Response received. Return to the Happy MCP tab to check and finish authorization. No tool has been called.")
		return
	}
	if p, ok := s.webdavManagementPrincipal(r); !ok || p.Role != "owner" || p.Scoped {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	access, e := s.fileAccess(r)
	if e != nil {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	defer access.Close()
	select {
	case s.mcpExternalSlot <- struct{}{}:
		defer func() { <-s.mcpExternalSlot }()
	default:
		fileServerProblem(w, 429, "mcp_external_busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	stop := context.AfterFunc(access.Context(), cancel)
	defer stop()
	allowed := func() bool {
		if ctx.Err() != nil || access.Check() != nil {
			return false
		}
		p, ok := s.webdavManagementPrincipal(r)
		return ok && p.Role == "owner" && !p.Scoped
	}
	if !allowed() {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	owner := davAccessIdentity(access)
	in := s.mcpBrowserOAuth
	if in != nil && (!time.Now().Before(in.expiry) || (in.flow != nil && in.flow.Status() == "expired")) {
		s.mcpBrowserOAuth = nil
		in = nil
	}
	requireReview := func() { fileServerProblem(w, 409, "mcp_external_review_required") }
	switch r.URL.Path {
	case mcpExternalOAuthRoute + "/status":
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 405, "mcp_external_method")
			return
		}
		if in == nil || in.identity != owner || in.flow == nil {
			requireReview()
			return
		}
		fileServerJSON(w, 200, map[string]string{"state": in.flow.Status()})
	case mcpExternalOAuthRoute + "/preview", mcpExternalOAuthRoute + "/start", mcpExternalOAuthRoute + "/finish", mcpExternalOAuthRoute + "/cancel":
		if r.Method != "POST" {
			fileServerProblem(w, 405, "mcp_external_method")
			return
		}
		body, ok := mcpBody(w, r)
		if !ok {
			return
		}
		if r.URL.Path == mcpExternalOAuthRoute+"/preview" {
			var blank struct{}
			if !decodeWebDAVControl(body, &blank) {
				fileServerProblem(w, 400, "mcp_external_input")
				return
			}
			if in != nil && in.flow != nil {
				requireReview()
				return
			}
			view, digest, e := s.mcpExternal.Review()
			if e != nil || (view.State != "oauth_pending" && !view.BrowserReauthorize) || !allowed() {
				requireReview()
				return
			}
			expiry := time.Now().Add(90 * time.Second)
			id := core.NewID()
			s.mcpBrowserOAuth = &mcpBrowserOAuthIntent{id: id, identity: owner, digest: digest, expiry: expiry}
			fileServerJSON(w, 200, map[string]string{"id": id, "endpoint": view.Endpoint, "issuer": view.Issuer, "scope": view.Scope, "expires": expiry.UTC().Format(time.RFC3339Nano)})
			return
		}
		var request struct {
			ID      string `json:"id"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeWebDAVControl(body, &request) || request.ID == "" || !request.Confirm {
			fileServerProblem(w, 400, "mcp_external_input")
			return
		}
		if in == nil || in.id != request.ID || in.identity != owner {
			requireReview()
			return
		}
		switch r.URL.Path {
		case mcpExternalOAuthRoute + "/start":
			if in.flow != nil {
				requireReview()
				return
			}
			s.mcpBrowserOAuth = nil // a failed or uncertain begin cannot be replayed
			flow, link, e := s.mcpExternal.BeginBrowserOAuth(ctx, in.digest, s.origin+mcpcatalog.BrowserOAuthCallbackPath)
			if e != nil || !allowed() {
				fileServerProblem(w, 409, "mcp_external_oauth_unconfirmed")
				return
			}
			in.flow = flow
			in.expiry = time.Now().Add(2 * time.Minute)
			s.mcpBrowserOAuth = in
			fileServerJSON(w, 200, map[string]string{"state": "waiting", "link": link})
		case mcpExternalOAuthRoute + "/cancel":
			s.mcpBrowserOAuth = nil
			fileServerJSON(w, 200, map[string]string{"state": "cancelled"})
		case mcpExternalOAuthRoute + "/finish":
			if in.flow == nil || in.flow.Status() != "ready" {
				requireReview()
				return
			}
			s.mcpBrowserOAuth = nil // preserve at-most-once intent, even on uncertain outcomes
			if e := in.flow.Finish(ctx, allowed); e != nil || !allowed() {
				fileServerProblem(w, 409, "mcp_external_oauth_unconfirmed")
				return
			}
			s.mcpExternalIntent = nil
			s.mcpExternalGate.clear()
			fileServerJSON(w, 200, map[string]string{"state": "connected"})
		}
	}
}
