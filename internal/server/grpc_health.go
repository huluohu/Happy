package server

import (
	"encoding/json"
	"net/http"

	"happy.local/happy/internal/core"
)

func (s *Server) serveGRPCUpstreamHealth(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != http.MethodPost {
		problem(w, 405, "method")
		return
	}
	if !s.requireTLS || p.Role != "owner" || p.Scoped || len(r.Header.Values("Origin")) != 1 ||
		len(r.Header.Values("X-Happy-Owner")) != 1 || r.Header.Get("X-Happy-Owner") != s.ownerStamp(p) ||
		!s.storageCapacitySessionMatches(r, p) {
		problem(w, 403, "forbidden")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		problem(w, 400, "invalid_input")
		return
	}
	var input struct {
		Name    string          `json:"name"`
		Version *uint64         `json:"version"`
		Service json.RawMessage `json:"service"`
	}
	if !decodeDAVObject(w, r, &input, 512, map[string]bool{"name": true, "version": true, "service": true}) {
		return
	}
	if input.Name == "" || input.Version == nil {
		problem(w, 400, "invalid_input")
		return
	}
	if !s.storageCapacitySessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	var services []string
	if input.Service != nil {
		var service string
		if json.Unmarshal(input.Service, &service) != nil || service == "" {
			problem(w, 400, "invalid_input")
			return
		}
		services = append(services, service)
	}
	result, err := s.gateway.ProbeGRPCUpstream(r.Context(), p, input.Name, *input.Version, services...)
	if !s.storageCapacitySessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	if err != nil {
		if err.Error() == "grpc_health_busy" {
			problem(w, 429, "grpc_health_busy")
			return
		}
		s.err(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, 200, result)
}
