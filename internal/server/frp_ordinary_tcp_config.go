package server

import (
	"context"
	"net/http"
)

const ordinaryFRPTCPConfigPath = ordinaryFRPTCPPath + "/config"
const ordinaryFRPTCPConfigReviewPath = ordinaryFRPTCPConfigPath + "/preview"

type OrdinaryTCPConfigGrant struct {
	ID         string `json:"id"`
	RelayPort  int    `json:"relayPort"`
	TargetPort int    `json:"targetPort"`
}

type OrdinaryTCPConfigRow struct {
	ID    string `json:"id"`
	Grant string `json:"grant"`
	Label string `json:"label"`
	Busy  bool   `json:"busy"`
}

type OrdinaryTCPConfigView struct {
	Available bool                     `json:"available"`
	Blocked   bool                     `json:"blocked"`
	Revision  string                   `json:"revision"`
	Grants    []OrdinaryTCPConfigGrant `json:"grants"`
	Rows      []OrdinaryTCPConfigRow   `json:"rows"`
}

type OrdinaryTCPConfigCommand struct {
	ID       string `json:"id"`
	Grant    string `json:"grant"`
	Label    string `json:"label"`
	Action   string `json:"action"`
	Revision string `json:"revision"`
	Plan     string `json:"plan,omitempty"`
	Confirm  bool   `json:"confirm"`
	Actor    string `json:"-"`
	Session  string `json:"-"`
}

type OrdinaryTCPConfigPlan struct {
	ID       string `json:"id"`
	Grant    string `json:"grant"`
	Label    string `json:"label"`
	Action   string `json:"action"`
	Revision string `json:"revision"`
	Plan     string `json:"plan"`
}

type OrdinaryTCPConfigReceipt struct {
	Applied string                `json:"applied"`
	View    OrdinaryTCPConfigView `json:"view"`
}

type ordinaryTCPConfigManager interface {
	ConfigView() OrdinaryTCPConfigView
	ReviewConfig(context.Context, OrdinaryTCPConfigCommand) (OrdinaryTCPConfigPlan, error)
	ChangeConfig(context.Context, OrdinaryTCPConfigCommand) (OrdinaryTCPConfigReceipt, error)
}

func (s *Server) serveOrdinaryFRPTCPConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_ordinary_forbidden")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_ordinary_config_invalid")
		return
	}
	m, ok := s.ordinaryFRPTCP.(ordinaryTCPConfigManager)
	if !ok {
		fileServerProblem(w, 404, "frp_ordinary_config_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path != ordinaryFRPTCPConfigPath || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "frp_ordinary_config_invalid")
			return
		}
		fileServerJSON(w, 200, m.ConfigView())
	case http.MethodPost:
		var cmd OrdinaryTCPConfigCommand
		if !decodeFrontendTLS(w, r, &cmd) {
			return
		}
		cmd.Actor, cmd.Session = p.Actor, p.Session
		if r.URL.Path == ordinaryFRPTCPConfigReviewPath {
			plan, err := m.ReviewConfig(r.Context(), cmd)
			if err != nil {
				fileServerProblem(w, 409, "frp_ordinary_config_conflict")
				return
			}
			fileServerJSON(w, 200, plan)
			return
		}
		if !cmd.Confirm || cmd.Plan == "" {
			fileServerProblem(w, 400, "frp_ordinary_config_invalid")
			return
		}
		var result OrdinaryTCPConfigReceipt
		err := s.gateway.AdmitOrdinaryFRPSelection(p, func() error {
			var e error
			result, e = m.ChangeConfig(r.Context(), cmd)
			return e
		})
		if err != nil {
			switch err.Error() {
			case "frp_ordinary_config_conflict", "frp_ordinary_config_unknown":
				fileServerProblem(w, 409, err.Error())
			default:
				fileServerProblem(w, 403, "frp_ordinary_forbidden")
			}
			return
		}
		fileServerJSON(w, 200, result)
	default:
		fileServerProblem(w, 405, "frp_ordinary_method")
	}
}
