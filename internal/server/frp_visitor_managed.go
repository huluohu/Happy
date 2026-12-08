package server

import (
	"net/http"
)

const frpVisitorPath = "/api/frp-peer/visitor"

type FRPVisitorProfile struct {
	RelayIP       string `json:"relayIP"`
	RelayPort     int    `json:"relayPort"`
	VisitorPort   int    `json:"visitorPort"`
	CA            string `json:"ca"`
	Certificate   string `json:"certificate"`
	PrivateKey    string `json:"privateKey"`
	Token         string `json:"token"`
	VisitorSecret string `json:"visitorSecret"`
}

type FRPVisitorCommand struct {
	Action   string            `json:"action"`
	Revision string            `json:"revision"`
	Confirm  bool              `json:"confirm"`
	Profile  FRPVisitorProfile `json:"profile"`
}

type FRPVisitorView struct {
	State       string `json:"state"`
	Revision    string `json:"revision"`
	RelayIP     string `json:"relayIP,omitempty"`
	RelayPort   int    `json:"relayPort,omitempty"`
	VisitorPort int    `json:"visitorPort,omitempty"`
}

type FRPVisitorManager interface {
	View() FRPVisitorView
	Change(FRPVisitorCommand) (FRPVisitorView, error)
}

func (s *Server) ConfigureFRPVisitor(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpVisitor = manager
	}
}

func (s *Server) serveFRPVisitor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_visitor_forbidden")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_visitor_invalid")
		return
	}
	if s.frpVisitor == nil {
		fileServerProblem(w, 404, "frp_visitor_unavailable")
		return
	}
	switch r.Method {
	case "GET":
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		fileServerJSON(w, 200, s.frpVisitor.View())
	case "POST":
		var input FRPVisitorCommand
		if !decodeFrontendTLS(w, r, &input) {
			return
		}
		if !input.Confirm || input.Revision == "" ||
			input.Action != "save" && input.Profile != (FRPVisitorProfile{}) {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		out, e := s.frpVisitor.Change(input)
		if e != nil {
			code := e.Error()
			switch code {
			case "frp_visitor_invalid", "frp_visitor_credentials_invalid":
				fileServerProblem(w, 400, code)
			case "frp_visitor_conflict", "frp_visitor_unconfigured", "frp_visitor_active",
				"frp_visitor_unavailable", "frp_visitor_port_in_use", "frp_visitor_storage_failed":
				fileServerProblem(w, 409, code)
			default:
				fileServerProblem(w, 409, "frp_visitor_unavailable")
			}
			return
		}
		fileServerJSON(w, 200, out)
	default:
		fileServerProblem(w, 405, "frp_visitor_method")
	}
}
