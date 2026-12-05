package core

import (
	"bytes"
	"encoding/json"
	"time"
)

// TCP policy limits apply only to ordinary TCP; the existing global budget and
// source/identity admission remain authoritative. Zero is the historical default.
func tcpLimit(s Spec) int {
	if s.TCPMaxConnections == 0 {
		return 64
	}
	return s.TCPMaxConnections
}
func tcpIdle(s Spec) time.Duration {
	n := s.TCPIdleSeconds
	if n == 0 {
		n = 60
	}
	return time.Duration(n) * time.Second
}
func validateTCPPolicy(s Spec) error {
	if s.TCPMaxConnections < 0 || s.TCPMaxConnections > 64 || s.TCPIdleSeconds < 0 || s.TCPIdleSeconds > 300 || s.Kind != "" && s.Kind != "tcp" && (s.TCPMaxConnections != 0 || s.TCPIdleSeconds != 0) {
		return fail("tcp_policy_invalid")
	}
	return nil
}
func sameTCPPolicy(a, b Spec) bool { return tcpLimit(a) == tcpLimit(b) && tcpIdle(a) == tcpIdle(b) }
func (g *Gateway) tcpPolicyChangeLocked(s Spec) error {
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.Enabled && serviceKind(old) == "tcp" && !sameTCPPolicy(old, s) {
			return fail("tcp_policy_change_requires_stop")
		}
	}
	return nil
}

// Do not interpret explicit JSON null as an omitted integer/default. Other
// historical fields retain their existing decoding rules.
func (s *Spec) validateTCPPolicyJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("tcp_policy_invalid")
	}
	return s.validateTCPPolicyJSONFields(fields)
}

func (s *Spec) validateTCPPolicyJSONFields(fields map[string]json.RawMessage) error {
	for _, name := range []string{"tcpMaxConnections", "tcpIdleSeconds"} {
		if value, present := fields[name]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("tcp_policy_invalid")
		}
	}
	return validateTCPPolicy(*s)
}
