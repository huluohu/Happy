package server

import (
	"errors"
	"net/http"

	"happy.local/happy/internal/core"
)

const managedFRPLocalStatusPath = "/api/frp-local/status"

func (s *Server) ConfigureNativeFRPLocalStatus(status func() core.NativeFRPLocalStatus) error {
	if !s.requireTLS || status == nil {
		return errors.New("frp_native_local_profile_invalid")
	}
	s.nativeFRPStatus = status
	return nil
}
func (s *Server) serveNativeFRPLocalStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireTLS {
		fileServerProblem(w, 404, "frp_native_local_not_enabled")
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_native_local_forbidden")
		return
	}
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fileServerProblem(w, 405, "frp_native_local_method")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_native_local_input")
		return
	}
	view := core.NativeFRPLocalStatus{}
	if s.nativeFRPStatus != nil {
		view = s.nativeFRPStatus()
	}
	fileServerJSON(w, 200, view)
}
