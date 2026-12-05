// Package mcp contains the internal capability adapter. It deliberately does not
// expose a network transport until 2026-07-28 envelope/auth conformance is verified.
package mcp

import (
	"fmt"
	"happy.local/happy/internal/core"
	"time"
)

const ProtocolBaseline = "2026-07-28"

type Grant struct {
	Principal    core.Principal
	Expires      time.Time
	ReadServices bool
	ServiceNames map[string]bool
}
type Reader struct{ Gateway *core.Gateway }
type Tool struct {
	Name        string         `json:"name"`
	InputSchema map[string]any `json:"inputSchema"`
}
type Result struct {
	Version    uint64                `json:"version"`
	Services   []core.ServiceSummary `json:"services"`
	Runtime    map[string]string     `json:"runtime"`
	EvidenceAt time.Time             `json:"evidenceAt"`
}

func (r Reader) allowed(g Grant) bool {
	if !g.ReadServices || !time.Now().Before(g.Expires) {
		return false
	}
	_, e := r.Gateway.Snapshot(g.Principal)
	return e == nil
}
func (r Reader) Tools(g Grant) []Tool {
	if !r.allowed(g) {
		return []Tool{}
	}
	return []Tool{{Name: "happy.services.read", InputSchema: map[string]any{"type": "object", "additionalProperties": false}}}
}
func (r Reader) Call(g Grant, name string, args map[string]any) (Result, error) {
	if !r.allowed(g) {
		return Result{}, fmt.Errorf("scope_denied")
	}
	if name != "happy.services.read" {
		return Result{}, fmt.Errorf("tool_unavailable")
	}
	if len(args) != 0 {
		return Result{}, fmt.Errorf("invalid_arguments")
	}
	principal := g.Principal
	// Legacy internal callers without enrolled identity retain their historical
	// explicit grant projection. Never rewrite an issued or recovery principal.
	if r.Gateway.AuthenticationMode() == "bootstrap-token" {
		principal.Scoped = true
		principal.ServiceNames = map[string]bool{}
		for name, allowed := range g.ServiceNames {
			if allowed && (!g.Principal.Scoped && g.Principal.ServiceNames == nil || g.Principal.ServiceNames[name]) {
				principal.ServiceNames[name] = true
			}
		}
	}
	// Snapshot reauthorizes after the mode observation, so enrollment racing this
	// legacy branch can only reject it, not grant enrolled authority.
	s, e := r.Gateway.Snapshot(principal)
	if e != nil {
		return Result{}, e
	}
	services := []core.Spec{}
	runtime := map[string]string{}
	for _, service := range s.Services {
		if g.ServiceNames[service.Name] {
			services = append(services, service)
			runtime[service.Name] = s.Runtime[service.Name]
		}
	}
	return Result{Version: s.Version, Services: core.SummarizeServices(services), Runtime: runtime, EvidenceAt: time.Now().UTC()}, nil
}
