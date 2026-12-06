package server

import (
	"errors"
	"net/http"

	"happy.local/happy/internal/core"
)

const frpPeerStatusPath = "/api/frp-peer/status"

func (s *Server) ConfigureFRPPeerStatus(read func() core.FRPPeerStatus) error {
	if !s.requireTLS || read == nil {
		return errors.New("frp_peer_status_profile_invalid")
	}
	s.frpPeerStatus = read
	return nil
}
func (s *Server) serveFRPPeerStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_peer_status_forbidden")
		return
	}
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fileServerProblem(w, 405, "frp_peer_status_method")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_peer_status_input")
		return
	}
	view := core.FRPPeerStatus{}
	if s.frpPeerStatus != nil {
		view = s.frpPeerStatus()
	}
	fileServerJSON(w, 200, view)
}
