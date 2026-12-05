package core

import "net"

func isPortForward(s Spec) bool { return serviceKind(s) == "tcp" || serviceKind(s) == "udp" }
func forwardingLoopbackEndpoint(raw string) bool {
	a, p, ok := parseBackendEndpoint(raw)
	return ok && p >= 1024 && loopbackBackend(a)
}
func forwardingIPv6(s Spec) bool {
	if !isPortForward(s) {
		return false
	}
	for _, raw := range []string{s.Listen, s.Target} {
		if a, _, ok := parseBackendEndpoint(raw); ok && a.Is6() {
			return true
		}
	}
	return false
}

// Family selection is not permission. Callers validate the Spec separately;
// ephemeral port zero remains available to internal socket constructors/tests.
func forwardingSocketNetwork(protocol, raw string) (string, error) {
	host, _, err := net.SplitHostPort(raw)
	a, ok := nativeBackendAddress(host)
	if err != nil || !ok {
		return "", fail("invalid_spec")
	}
	if a.Is6() {
		return protocol + "6", nil
	}
	return protocol + "4", nil
}

// Management guards parse both literal families without widening private-v1.
func managementLiteralEndpoint(raw string) (int, bool) {
	_, p, ok := parseBackendEndpoint(raw)
	return p, ok && p >= 1024
}
