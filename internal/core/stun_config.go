package core

import (
	"happy.local/happy/internal/stunwire"
	"reflect"
	"time"
)

const stunProbeOperation = "stun.binding"

type STUNConfig struct {
	Server    string `json:"server"`
	Transport string `json:"transport,omitempty"`
	TimeoutMS int    `json:"timeoutMs"`
	Attempts  int    `json:"attempts"`
}
type STUNObservation struct {
	Scope       string    `json:"scope"`
	Server      string    `json:"server"`
	Transport   string    `json:"transport,omitempty"`
	Mapped      string    `json:"mapped"`
	ObservedAt  time.Time `json:"observedAt"`
	ElapsedMS   int64     `json:"elapsedMs"`
	Attempts    int       `json:"attempts"`
	Fingerprint string    `json:"fingerprint"`
}

func validateSTUN(s Spec) error {
	if s.STUN == nil || !namePattern.MatchString(s.Name) {
		return fail("stun_invalid")
	}
	c := *s.STUN
	if _, e := stunwire.Endpoint(c.Server); e != nil || c.TimeoutMS < 500 || c.TimeoutMS > 3000 || c.Attempts < 1 || c.Attempts > 3 {
		return fail("stun_invalid")
	}
	if !validSTUNTransport(c.Transport, c.Attempts) {
		return fail("stun_invalid")
	}
	if !reflect.DeepEqual(s, Spec{Kind: "stun", Name: s.Name, Enabled: s.Enabled, STUN: &c}) {
		return fail("stun_invalid")
	}
	return nil
}

// Empty transport is the historical UDP wire format and keeps old state hashes.
func validSTUNTransport(transport string, attempts int) bool {
	return (transport == "" || transport == "udp") && attempts >= 1 && attempts <= 3 ||
		transport == "tcp" && attempts == 1
}

func observationOperation(operation string) bool {
	return operation == ddnsSyncOperation || operation == stunProbeOperation
}
func (g *Gateway) stunSpecLocked(name string) (Spec, error) {
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == "stun" {
			return copySpec(s), nil
		}
	}
	return Spec{}, fail("stun_unavailable")
}
func validateSTUNManagement(s Spec, port int) error {
	if s.Kind == "stun" && s.STUN != nil {
		a, e := stunwire.Endpoint(s.STUN.Server)
		if e != nil {
			return fail("stun_invalid")
		}
		if int(a.Port()) == port {
			return fail("network_management_port_reserved")
		}
	}
	return nil
}
func validSTUNCode(s string) bool {
	switch s {
	case "stun_invalid", "stun_disabled", "stun_busy", "stun_timeout", "stun_cancelled", "stun_protocol", "stun_auth_unsupported", "stun_redirect_unsupported", "stun_unknown_attribute", "stun_config_changed", "stun_invalid_response", "stun_unavailable", "stun_server_error":
		return true
	}
	return false
}
