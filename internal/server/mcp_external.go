package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/mcpcatalog"
)

const mcpExternalPath = "/api/mcp/external"

type mcpExternalReview struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	PrivateIP   string `json:"privateIP,omitempty"`
	Action      string `json:"action"`
	Tool        string `json:"tool,omitempty"`
	Resource    string `json:"resource,omitempty"`
	ResourceURI string `json:"resourceURI,omitempty"`
	Expires     string `json:"expires"`
}

type mcpExternalIntent struct {
	view     mcpExternalReview
	digest   [32]byte
	identity davRegistryIdentity
	expires  time.Time
}

// Protected by the same one-slot gate as reviews and outbound calls.
type mcpExternalOwnerGate struct {
	required bool
	granted  bool
	owner    davRegistryIdentity
	digest   [32]byte
}

func (g *mcpExternalOwnerGate) observe(v core.ExternalMCPConnection, digest [32]byte) {
	// Do not silently downgrade any live managed enrollment. A process restart
	// grants nothing; the original flag remains in the owner-private profile.
	g.required = g.required || v.RequireHappyApproval
	if v.State != "connected" || g.digest != digest {
		g.clear()
	}
}
func (g *mcpExternalOwnerGate) clear() {
	g.granted = false
	g.owner = davRegistryIdentity{}
	g.digest = [32]byte{}
}
func (g *mcpExternalOwnerGate) allows(owner davRegistryIdentity, digest [32]byte) bool {
	return !g.required || g.granted && g.owner == owner && g.digest == digest
}
func (g *mcpExternalOwnerGate) allowsAction(a string, owner davRegistryIdentity, digest [32]byte) bool {
	allowed := g.allows(owner, digest)
	if a == "authorize" {
		return g.required && !allowed
	}
	return a == "disconnect" || allowed
}

// ConfigureExternalMCP installs an opt-in private source before serving HTTP.
func (s *Server) ConfigureExternalMCP(path, tool string) error {
	_, port, err := net.SplitHostPort(s.host)
	if err != nil || !s.requireTLS {
		return errors.New("mcp_external_configuration")
	}
	p, err := core.OpenExternalMCPProfile(path, port, tool)
	if err != nil {
		return err
	}
	v, digest, err := p.Review()
	if err != nil {
		return err
	}
	s.mcpExternal = p
	s.mcpExternalGate.observe(v, digest)
	s.mcpExternalSlot = make(chan struct{}, 1)
	return nil
}

func (s *Server) serveExternalMCP(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "mcp_external_input")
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
	if s.mcpExternal == nil {
		fileServerProblem(w, 404, "mcp_external_not_enabled")
		return
	}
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
	alive := func() bool { return ctx.Err() == nil && access.Check() == nil }
	if !alive() {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	approvedOwner := davAccessIdentity(access)
	switch r.URL.Path {
	case mcpExternalPath:
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 405, "mcp_external_method")
			return
		}
		view, digest, e := s.mcpExternal.Review()
		if !alive() {
			fileServerProblem(w, 403, "mcp_external_forbidden")
			return
		}
		if e != nil {
			s.mcpExternalGate.clear()
			fileServerProblem(w, 503, "mcp_external_unavailable")
			return
		}
		s.mcpExternalGate.observe(view, digest)
		if view.State == "connected" && !s.mcpExternalGate.allows(approvedOwner, digest) {
			view = core.ExternalMCPConnection{State: "approval_required", Endpoint: view.Endpoint, PrivateIP: view.PrivateIP, AccessExpired: view.AccessExpired}
		}
		fileServerJSON(w, 200, view)
	case mcpExternalPath + "/preview", mcpExternalPath + "/execute", mcpExternalPath + "/cancel":
		if r.Method != http.MethodPost {
			fileServerProblem(w, 405, "mcp_external_method")
			return
		}
		body, ok := mcpBody(w, r)
		if !ok {
			return
		}
		if r.URL.Path == mcpExternalPath+"/preview" {
			in, ok := parseMCPExternalPreview(body)
			if !ok {
				fileServerProblem(w, 400, "mcp_external_input")
				return
			}
			view, digest, e := s.mcpExternal.Review()
			if !alive() {
				fileServerProblem(w, 403, "mcp_external_forbidden")
				return
			}
			if e != nil {
				s.mcpExternalGate.clear()
				fileServerProblem(w, 503, "mcp_external_unavailable")
				return
			}
			s.mcpExternalGate.observe(view, digest)
			if view.State != "connected" || !s.mcpExternalGate.allowsAction(in.Action, approvedOwner, digest) || (in.Action == "revoke" && view.RevocationEndpoint == "") || (in.Action == "call" && view.Tool == "") || ((in.Action == "resources" || in.Action == "resource-pages" || in.Action == "resource-preview") && !view.ResourceNames) {
				fileServerProblem(w, 409, "mcp_external_not_available")
				return
			}
			if view.AccessExpired && (in.Action == "authorize" || in.Action == "list" || in.Action == "call" || in.Action == "resources" || in.Action == "resource-pages" || in.Action == "resource-preview") {
				fileServerProblem(w, 409, "mcp_external_access_expired")
				return
			}
			target := view.Endpoint
			if in.Action == "revoke" {
				target = view.RevocationEndpoint
			}
			expires := time.Now().Add(90 * time.Second)
			review := mcpExternalReview{ID: core.NewID(), Target: target, PrivateIP: view.PrivateIP, Action: in.Action, Expires: expires.UTC().Format(time.RFC3339Nano)}
			if in.Action == "call" {
				review.Tool = view.Tool
			}
			if in.Action == "resource-preview" {
				review.Resource = in.Resource
			}
			s.mcpExternalIntent = &mcpExternalIntent{view: review, digest: digest, identity: approvedOwner, expires: expires}
			fileServerJSON(w, 200, review)
			return
		}
		if r.URL.Path == mcpExternalPath+"/cancel" {
			var in struct {
				PlanID string `json:"planId"`
			}
			if !decodeWebDAVControl(body, &in) || in.PlanID == "" {
				fileServerProblem(w, 400, "mcp_external_input")
				return
			}
			if !alive() {
				fileServerProblem(w, 403, "mcp_external_forbidden")
				return
			}
			if _, ok := s.takeMCPExternalIntent(in.PlanID, approvedOwner); !ok {
				fileServerProblem(w, 409, "mcp_external_review_required")
				return
			}
			fileServerJSON(w, 200, map[string]string{"state": "cancelled"})
			return
		}
		var in struct {
			PlanID  string `json:"planId"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeWebDAVControl(body, &in) || !in.Confirm || in.PlanID == "" {
			fileServerProblem(w, 400, "mcp_external_input")
			return
		}
		intent, ok := s.takeMCPExternalIntent(in.PlanID, approvedOwner)
		if !ok {
			fileServerProblem(w, 409, "mcp_external_review_required")
			return
		}
		if !alive() {
			fileServerProblem(w, 403, "mcp_external_forbidden")
			return
		}
		current, digest, e := s.mcpExternal.Review()
		if !alive() {
			fileServerProblem(w, 403, "mcp_external_forbidden")
			return
		}
		if e != nil || current.State != "connected" || digest != intent.digest {
			s.mcpExternalGate.clear()
			fileServerProblem(w, 409, "mcp_external_review_required")
			return
		}
		s.mcpExternalGate.observe(current, digest)
		if !s.mcpExternalGate.allowsAction(intent.view.Action, approvedOwner, digest) {
			fileServerProblem(w, 409, "mcp_external_review_required")
			return
		}
		if intent.view.Action == "authorize" {
			if current.AccessExpired {
				fileServerProblem(w, 409, "mcp_external_access_expired")
				return
			}
			s.mcpExternalGate.granted = true
			s.mcpExternalGate.owner = approvedOwner
			s.mcpExternalGate.digest = digest
			fileServerJSON(w, 200, map[string]string{"state": "authorized"})
			return
		}
		if intent.view.Action == "list" || intent.view.Action == "resources" || intent.view.Action == "resource-pages" {
			list, state := s.mcpExternal.List, "listed"
			if intent.view.Action == "resources" {
				list, state = s.mcpExternal.ListResources, "resources_listed"
			} else if intent.view.Action == "resource-pages" {
				state = "resource_pages_listed"
				list = func(ctx context.Context, approved [32]byte) ([]string, bool, error) {
					stillApproved := func() bool {
						return alive() && time.Now().Before(intent.expires) &&
							s.mcpExternalGate.allowsAction("resource-pages", approvedOwner, approved)
					}
					return s.mcpExternal.ListResourcePages(ctx, approved, stillApproved)
				}
			}
			names, limited, e := list(ctx, intent.digest)
			if access.Check() != nil {
				fileServerProblem(w, 403, "mcp_external_forbidden")
				return
			}
			if e != nil {
				externalMCPError(w, e)
				return
			}
			if names == nil {
				names = []string{}
			}
			fileServerJSON(w, 200, map[string]any{"state": state, "names": names, "limited": limited})
			return
		}
		if intent.view.Action == "resource-preview" || intent.view.Action == "resource-read" {
			s.executeMCPExternalResource(w, ctx, alive, intent)
			return
		}
		if intent.view.Action == "call" {
			body, e := s.mcpExternal.CallApproved(ctx, intent.digest, intent.view.Tool)
			if access.Check() != nil {
				fileServerProblem(w, 403, "mcp_external_forbidden")
				return
			}
			if e != nil {
				externalMCPError(w, e)
				return
			}
			fileServerJSON(w, 200, map[string]string{"state": "called", "tool": intent.view.Tool, "text": body})
			return
		}
		if intent.view.Action != "disconnect" && intent.view.Action != "revoke" {
			fileServerProblem(w, 409, "mcp_external_not_available")
			return
		}
		s.mcpExternalGate.clear()
		revoke := intent.view.Action == "revoke"
		e = s.mcpExternal.Disconnect(ctx, intent.digest, revoke)
		if access.Check() != nil {
			fileServerProblem(w, 403, "mcp_external_forbidden")
			return
		}
		if e != nil {
			externalMCPError(w, e)
			return
		}
		state := "disconnected"
		if revoke {
			state = "provider_request_accepted"
		}
		fileServerJSON(w, 200, map[string]string{"state": state})
	}
}

// The handler holds the one-slot transport gate; cancelled, expired and
// executed IDs cannot be used again.
func (s *Server) takeMCPExternalIntent(planID string, owner davRegistryIdentity) (*mcpExternalIntent, bool) {
	current := s.mcpExternalIntent
	if current == nil {
		return nil, false
	}
	if !time.Now().Before(current.expires) {
		s.mcpExternalIntent = nil
		return nil, false
	}
	if current.view.ID != planID || current.identity != owner {
		return nil, false
	}
	s.mcpExternalIntent = nil
	return current, true
}

func externalMCPError(w http.ResponseWriter, e error) {
	switch e.Error() {
	case "mcp_protected_changed", "mcp_protected_disconnected":
		fileServerProblem(w, 409, "mcp_external_review_required")
	case "mcp_local_tool_no_confirmed_text_result_not_retried":
		fileServerProblem(w, 502, "mcp_external_call_unconfirmed")
	case "mcp_protected_resource_changed":
		fileServerProblem(w, 409, "mcp_external_resource_changed")
	case "mcp_protected_resource_result_unconfirmed":
		fileServerProblem(w, 502, "mcp_external_resource_unconfirmed")
	case "mcp_local_tool_not_eligible", "mcp_external_not_available", "mcp_catalog_resources_not_advertised", "mcp_protected_resource_not_eligible":
		fileServerProblem(w, 409, "mcp_external_not_available")
	case "mcp_protected_access_expired":
		fileServerProblem(w, 409, "mcp_external_access_expired")
	case "mcp_protected_credentials_rejected":
		fileServerProblem(w, 409, "mcp_external_provider_credentials_rejected")
	case "mcp_protected_busy":
		fileServerProblem(w, 429, "mcp_external_busy")
	case "mcp_provider_revocation_unconfirmed_local_disconnect_committed":
		fileServerProblem(w, 502, "mcp_external_provider_unconfirmed_local_disconnected")
	default:
		fileServerProblem(w, 502, "mcp_external_unavailable")
	}
}

// Identification consumes the first approval. A read can only use the new
// server-minted approval bound to the same owner, enrollment and identifier.
func (s *Server) executeMCPExternalResource(w http.ResponseWriter, ctx context.Context, alive func() bool, intent *mcpExternalIntent) {
	v := intent.view
	body, err := s.mcpExternal.ExternalResourceText(ctx, intent.digest, v.Resource, v.ResourceURI, alive)
	if !alive() {
		fileServerProblem(w, 403, "mcp_external_forbidden")
		return
	}
	if err != nil {
		externalMCPError(w, err)
		return
	}
	if v.Action == "resource-preview" {
		expires := time.Now().Add(90 * time.Second)
		next := mcpExternalReview{ID: core.NewID(), Target: v.Target, PrivateIP: v.PrivateIP, Action: "resource-read", Resource: v.Resource, ResourceURI: body, Expires: expires.UTC().Format(time.RFC3339Nano)}
		s.mcpExternalIntent = &mcpExternalIntent{view: next, digest: intent.digest, identity: intent.identity, expires: expires}
		fileServerJSON(w, 200, next)
		return
	}
	// Limit UTF-8 text to keep a pessimistically JSON-escaped body under
	// the frontend cap. No control, invisible format, or replacement glyphs.
	if len(body) > 4096 || strings.ContainsFunc(body, func(r rune) bool {
		return r == '\uFFFD' || (r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)))
	}) {
		fileServerProblem(w, 502, "mcp_external_resource_unconfirmed")
		return
	}
	fileServerJSON(w, 200, map[string]string{"state": "resource_read", "resource": v.Resource, "text": body})
}

type mcpExternalPreviewInput struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

func parseMCPExternalPreview(body []byte) (mcpExternalPreviewInput, bool) {
	var resource mcpExternalPreviewInput
	if decodeWebDAVControl(body, &resource) {
		return resource, resource.Action == "resource-preview" && mcpcatalog.ValidProtectedResourceName(resource.Resource)
	}
	var old struct {
		Action string `json:"action"`
	}
	if !decodeWebDAVControl(body, &old) {
		return resource, false
	}
	switch old.Action {
	case "list", "disconnect", "revoke", "call", "resources", "resource-pages", "authorize":
		return mcpExternalPreviewInput{Action: old.Action}, true
	}
	return resource, false
}
