package server

import (
	"context"
	"net/http"
)

const namedFRPPairPath = "/api/frp-peer/named-pair"

type NamedFRPControlRequest struct {
	Action   string `json:"action"`
	Slot     string `json:"slot"`
	Version  uint64 `json:"version,omitempty"`
	Revision string `json:"revision,omitempty"`
	Preview  string `json:"preview,omitempty"`
	Confirm  bool   `json:"confirm,omitempty"`
}
type NamedFRPServiceView struct {
	Slot     string `json:"slot"`
	Host     string `json:"host"`
	State    string `json:"state"`
	Revision string `json:"revision,omitempty"`
}
type NamedFRPPairView struct {
	Port     uint16                 `json:"port"`
	Version  uint64                 `json:"version"`
	Services [2]NamedFRPServiceView `json:"services"`
}
type NamedFRPControlResult struct {
	Status              string `json:"status"`
	Preview             string `json:"preview,omitempty"`
	Slot                string `json:"slot,omitempty"`
	Host                string `json:"host,omitempty"`
	OtherHost           string `json:"otherHost,omitempty"`
	Port                uint16 `json:"port,omitempty"`
	Durable             bool   `json:"durable,omitempty"`
	Drained             bool   `json:"drained,omitempty"`
	WorkerStopped       bool   `json:"workerStopped,omitempty"`
	SameSiblingObserved bool   `json:"sameSiblingObserved,omitempty"`
}
type NamedFRPManager interface {
	ViewNamed() NamedFRPPairView
	ControlNamed(context.Context, [2]string, NamedFRPControlRequest, func() bool) NamedFRPControlResult
}

func (s *Server) ConfigureNamedFRP(m NamedFRPManager) {
	if s.requireTLS {
		s.namedFRP = m
	}
}
func (s *Server) serveNamedFRP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_visitor_forbidden")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fileServerProblem(w, 400, "frp_visitor_invalid")
		return
	}
	if s.namedFRP == nil {
		fileServerProblem(w, 404, "frp_visitor_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		fileServerJSON(w, 200, s.namedFRP.ViewNamed())
	case http.MethodPost:
		var q NamedFRPControlRequest
		if !decodeFrontendTLS(w, r, &q) {
			return
		}
		current := func() bool {
			same, ok := s.webdavManagementPrincipal(r)
			return ok && !same.Scoped && same.Role == "owner" && same.Actor == p.Actor && same.Session == p.Session && s.gateway.CheckMCPGrantOwner(same) == nil
		}
		if len(q.Slot) > 1 || len(q.Revision) > 32 || len(q.Preview) > 64 || len(q.Action) > 24 {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		result := s.namedFRP.ControlNamed(r.Context(), [2]string{p.Actor, p.Session}, q, current)
		if result.Status == "refused" {
			fileServerProblem(w, 409, "frp_named_control_refused")
			return
		}
		fileServerJSON(w, 200, result)
	default:
		fileServerProblem(w, 405, "frp_visitor_method")
	}
}
