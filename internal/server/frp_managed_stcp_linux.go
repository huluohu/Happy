//go:build linux && (happy_managed_stcp_owner || !happy_managed_stcp_helper)

package server

import (
	"happy.local/happy/internal/frpingress"
	"net/http"
	"time"
)

// The main server's Host, TLS and same-origin checks run before dispatch.
// An account epoch and the exact live owner session must survive confirmation.
func (s *Server) ConfigureManagedSTCP(m *frpingress.ManagedSTCPOwner) {
	if m != nil {
		s.configureSTCP(m, nil)
	}
}
func (s *Server) ConfigureManagedSTCPPreparation(prepare *frpingress.ManagedSTCPPreparation) {
	if prepare != nil {
		s.configureSTCP(nil, prepare)
	}
}
func (s *Server) configureSTCP(m *frpingress.ManagedSTCPOwner, prepare *frpingress.ManagedSTCPPreparation) {
	if (m == nil) == (prepare == nil) || s.managedSTCP != nil || !s.requireTLS {
		return
	}
	s.managedSTCP = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if (r.Method != http.MethodGet && r.Method != http.MethodPost) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		p, ok := s.webdavManagementPrincipal(r)
		live := func() bool { return s.gateway.CheckMCPGrantOwner(p) == nil }
		if !ok || p.Scoped || p.Role != "owner" || len(r.Header.Values("X-Happy-Session")) != 1 || !s.trackedSessionMatches(r, p) || !live() {
			fileServerProblem(w, 403, "frp_visitor_forbidden")
			return
		}
		fresh := func(ended time.Time) bool { return s.gateway.ManagedSTCPLoginAfter(p, ended) }
		if r.Method == http.MethodGet {
			if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
				fileServerProblem(w, 400, "frp_visitor_invalid")
				return
			}
			if prepare != nil {
				result := prepare.Prepare(r.Context(), p.Actor, p.IdentityEpoch, p.Session, nil, live)
				if result.Status == "refused" || !live() {
					fileServerProblem(w, 409, "frp_managed_control_refused")
					return
				}
				fileServerJSON(w, 200, result)
				return
			}
			state := m.ViewLogin(r.Context(), p.Actor, p.IdentityEpoch, p.Session, live, p.AuthVersion, fresh)
			if state.Status == "refused" || !live() {
				fileServerProblem(w, 409, "frp_managed_control_refused")
				return
			}
			fileServerJSON(w, 200, state)
			return
		}
		if prepare != nil {
			var q frpingress.STCPPrepareRequest
			if !decodeFrontendTLS(w, r, &q) {
				return
			}
			result := prepare.Prepare(r.Context(), p.Actor, p.IdentityEpoch, p.Session, &q, live)
			if result.Status == "refused" || !live() {
				fileServerProblem(w, 409, "frp_managed_control_refused")
				return
			}
			fileServerJSON(w, 200, result)
			return
		}
		var req struct {
			Action  string `json:"action"`
			Preview string `json:"preview,omitempty"`
			Confirm bool   `json:"confirm,omitempty"`
		}
		if !decodeFrontendTLS(w, r, &req) {
			return
		}
		result := m.ControlLogin(r.Context(), p.Actor, p.IdentityEpoch, p.Session, req.Action, req.Preview, req.Confirm, live, p.AuthVersion, fresh)
		if result.Status == "refused" {
			fileServerProblem(w, 409, "frp_managed_control_refused")
			return
		}
		fileServerJSON(w, 200, result)
	}
}
