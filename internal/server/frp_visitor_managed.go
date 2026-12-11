package server

import (
	"net/http"
)

const frpVisitorPath = "/api/frp-peer/visitor"
const frpConnectorPath = "/api/frp-peer/connector"
const frpRelayPath = "/api/frp-peer/relay"
const frpRelaySecondaryPath = "/api/frp-peer/relay-secondary"
const frpVisitorSecondaryPath = "/api/frp-peer/visitor-secondary"
const frpConnectorSecondaryPath = "/api/frp-peer/connector-secondary"

type FRPVisitorProfile struct {
	RelayIP             string `json:"relayIP"`
	RelayPort           int    `json:"relayPort"`
	VisitorPort         int    `json:"visitorPort"`
	TargetPort          int    `json:"targetPort,omitempty"`
	CA                  string `json:"ca"`
	Certificate         string `json:"certificate"`
	PrivateKey          string `json:"privateKey"`
	Token               string `json:"token"`
	VisitorSecret       string `json:"visitorSecret"`
	ServiceName         string `json:"serviceName,omitempty"`
	SecondServiceName   string `json:"secondServiceName,omitempty"`
	SecondServiceSecret string `json:"secondServiceSecret,omitempty"`
	ProbeSHA256         string `json:"probeSHA256,omitempty"`
	NamedTLSHost        string `json:"namedTLSHost,omitempty"`
}

type FRPVisitorCommand struct {
	Action   string            `json:"action"`
	Revision string            `json:"revision"`
	Confirm  bool              `json:"confirm"`
	Profile  FRPVisitorProfile `json:"profile"`
}

type FRPVisitorView struct {
	State    string `json:"state"`
	Revision string `json:"revision"`
	// Mutation receipt only: GET never proves which request stopped a run.
	StoppedFromRevision string   `json:"stoppedFromRevision,omitempty"`
	NamedTLSHost        string   `json:"namedTLSHost,omitempty"`
	RelayIP             string   `json:"relayIP,omitempty"`
	RelayPort           int      `json:"relayPort,omitempty"`
	VisitorPort         int      `json:"visitorPort,omitempty"`
	TargetPort          int      `json:"targetPort,omitempty"`
	BindAddresses       []string `json:"bindAddresses,omitempty"`
	ServiceName         string   `json:"serviceName,omitempty"`
	SecondServiceName   string   `json:"secondServiceName,omitempty"`
	ProbeSHA256         string   `json:"probeSHA256,omitempty"`
	Readiness           string   `json:"readiness,omitempty"`
	ReadinessValidForMS int64    `json:"readinessValidForMS,omitempty"`

	// Only a saved relay has an exact local bind address to confirm.
	BindAddressUnavailable bool `json:"bindAddressUnavailable,omitempty"`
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

func (s *Server) ConfigureFRPConnector(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpConnector = manager
	}
}

func (s *Server) ConfigureFRPRelay(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpRelay = manager
	}
}

func (s *Server) ConfigureFRPRelaySecondary(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpRelaySecondary = manager
	}
}

func (s *Server) ConfigureFRPVisitorSecondary(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpVisitorSecondary = manager
	}
}

func (s *Server) ConfigureFRPConnectorSecondary(manager FRPVisitorManager) {
	if s.requireTLS {
		s.frpConnectorSecondary = manager
	}
}

func managedFRPPeerPath(path string) bool {
	switch path {
	case frpVisitorPath, frpVisitorSecondaryPath, frpConnectorPath, frpConnectorSecondaryPath, frpRelayPath, frpRelaySecondaryPath:
		return true
	default:
		return false
	}
}

func (s *Server) serveFRPVisitor(w http.ResponseWriter, r *http.Request) {
	manager := s.frpVisitor
	switch r.URL.Path {
	case frpConnectorPath:
		manager = s.frpConnector
	case frpRelayPath:
		manager = s.frpRelay
	case frpRelaySecondaryPath:
		manager = s.frpRelaySecondary
	case frpVisitorSecondaryPath:
		manager = s.frpVisitorSecondary
	case frpConnectorSecondaryPath:
		manager = s.frpConnectorSecondary
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !s.requireTLS || !ok || p.Role != "owner" || p.Scoped || s.gateway.CheckMCPGrantOwner(p) != nil {
		fileServerProblem(w, 403, "frp_visitor_forbidden")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "frp_visitor_invalid")
		return
	}
	if manager == nil {
		fileServerProblem(w, 404, "frp_visitor_unavailable")
		return
	}
	switch r.Method {
	case "GET":
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "frp_visitor_invalid")
			return
		}
		fileServerJSON(w, 200, manager.View())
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
		out, e := manager.Change(input)
		if e != nil {
			code := e.Error()
			switch code {
			case "frp_visitor_invalid", "frp_visitor_credentials_invalid":
				fileServerProblem(w, 400, code)
			case "frp_visitor_conflict", "frp_visitor_unconfigured", "frp_visitor_active",
				"frp_visitor_unavailable", "frp_visitor_port_in_use", "frp_visitor_storage_failed",
				"frp_visitor_retired_key", "frp_visitor_retirement_limit", "frp_visitor_stop_unconfirmed":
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
