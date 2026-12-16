package server

import (
	"errors"
	"net/http"

	"happy.local/happy/internal/core"
)

const managedSMBStatusPath = "/api/smb-local/status"

func (s *Server) ConfigureNativeSMBStatus(status func() core.NativeSMBStatus) error {
	if !s.requireTLS || status == nil || s.nativeSMBSetup != nil {
		return errors.New("smb_native_profile_invalid")
	}
	s.nativeSMBStatus = status
	return nil
}

func (s *Server) serveNativeSMBStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireTLS {
		fileServerProblem(w, 404, "smb_native_not_enabled")
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "smb_native_forbidden")
		return
	}
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fileServerProblem(w, 405, "smb_native_method")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "smb_native_input")
		return
	}
	status := core.NativeSMBStatus{}
	if s.nativeSMBStatus != nil {
		status = s.nativeSMBStatus()
	}
	writable := status.Enabled && status.Listening && s.smbControl != nil && writeCapability(p) && r.TLS != nil
	status.DedicatedAccountTransports = status.DedicatedAccountTransports && writable && s.smbControl.retire != nil && s.smbControl.observe != nil
	if writable && s.smbControl.data != nil {
		fileServerJSON(w, 200, struct {
			core.NativeSMBStatus
			RevokeDataAccess bool `json:"revokeDataAccess"`
		}{status, true})
		return
	}
	fileServerJSON(w, 200, status)
}
