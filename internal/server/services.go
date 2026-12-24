package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

// services is the configuration the asking principal may see, with how each
// service is doing, for the pages that edit services. canWrite has the meaning
// it has on /api/state: the principal is an unrestricted owner.
func (s *Server) services(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	view, e := s.gateway.Services(p)
	if e != nil {
		s.err(w, e)
		return
	}
	write(w, 200, struct {
		core.ServicesView
		CanWrite                   bool `json:"canWrite"`
		PrivateNetworkBlocked      bool `json:"privateNetworkBlocked"`
		CanConfigurePrivateNetwork bool `json:"canConfigurePrivateNetwork"`
	}{view, writeCapability(p), s.gateway.PrivateNetworkBlocked(), s.gateway.CanConfigurePrivateNetwork(p)})
}
