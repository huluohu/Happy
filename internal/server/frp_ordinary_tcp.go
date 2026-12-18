package server

import (
	"context"
	"net/http"
)

const ordinaryFRPTCPPath = "/api/frp-peer/ordinary-tcp"
const ordinaryFRPTCPReviewPath = ordinaryFRPTCPPath + "/preview"

type OrdinaryTCPCommand struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
	Action   string `json:"action"`
	Confirm  bool   `json:"confirm"`
	Plan     string `json:"plan,omitempty"`
	Actor    string `json:"-"`
	Session  string `json:"-"`
}

type OrdinaryTCPReview struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
	Action   string `json:"action"`
	Plan     string `json:"plan"`
}

type OrdinaryTCPView struct {
	ID                   string `json:"id"`
	Label                string `json:"label,omitempty"`
	Revision             string `json:"revision"`
	State                string `json:"state"`
	RelayPort            int    `json:"relayPort"`
	TargetPort           int    `json:"targetPort"`
	StoppedFromRevision  string `json:"stoppedFromRevision,omitempty"`
	ActionPlan           string `json:"actionPlan,omitempty"`
	RelayPortObservation string `json:"relayPortObservation,omitempty"`
}

type OrdinaryTCPManager interface {
	Views() []OrdinaryTCPView
	Review(context.Context, OrdinaryTCPCommand) (OrdinaryTCPReview, error)
	Change(context.Context, OrdinaryTCPCommand) (OrdinaryTCPView, error)
}

func (s *Server) ConfigureOrdinaryFRPTCP(manager OrdinaryTCPManager) {
	if s.requireTLS {
		s.ordinaryFRPTCP = manager
	}
}

func (s *Server) serveOrdinaryFRPTCP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_ordinary_forbidden")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_ordinary_invalid")
		return
	}
	m := s.ordinaryFRPTCP
	if m == nil {
		fileServerProblem(w, 404, "frp_ordinary_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path != ordinaryFRPTCPPath || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "frp_ordinary_invalid")
			return
		}
		fileServerJSON(w, 200, m.Views())
	case http.MethodPost:
		var c OrdinaryTCPCommand
		if !decodeFrontendTLS(w, r, &c) {
			return
		}
		if c.ID == "" || c.Revision == "" || (c.Action != "start" && c.Action != "stop") {
			fileServerProblem(w, 400, "frp_ordinary_invalid")
			return
		}
		c.Actor, c.Session = p.Actor, p.Session
		if r.URL.Path == ordinaryFRPTCPReviewPath {
			if c.Confirm || c.Plan != "" {
				fileServerProblem(w, 400, "frp_ordinary_invalid")
				return
			}
			review, err := m.Review(r.Context(), c)
			if err != nil {
				fileServerProblem(w, 409, "frp_ordinary_conflict")
				return
			}
			fileServerJSON(w, 200, review)
			return
		}
		if !c.Confirm || c.Plan == "" {
			fileServerProblem(w, 400, "frp_ordinary_invalid")
			return
		}
		// The owner may have logged out while the confirmation body was read.
		if s.gateway.CheckMCPGrantOwner(p) != nil {
			fileServerProblem(w, 403, "frp_ordinary_forbidden")
			return
		}
		out, err := m.Change(r.Context(), c)
		if err != nil {
			code := "frp_ordinary_stop_unconfirmed"
			if err.Error() == "frp_ordinary_conflict" {
				code = "frp_ordinary_conflict"
			}
			fileServerProblem(w, 409, code)
			return
		}
		fileServerJSON(w, 200, out)
	default:
		fileServerProblem(w, 405, "frp_ordinary_method")
	}
}
