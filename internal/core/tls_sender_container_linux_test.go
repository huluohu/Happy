//go:build linux

package core

import (
	"net/netip"
	"testing"
)

func TestContainerCertificateSenderConfinesExactBridgePeer(t *testing.T) {
	n := netip.MustParsePrefix("172.30.92.0/24")
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("172.30.92.4")}
	for _, tt := range []struct {
		socket string
		want   bool
	}{
		{"172.30.92.5:16210", true},
		{"172.30.92.0:16210", false},
		{"172.30.92.1:16210", false},
		{"172.30.92.4:16210", false},
		{"172.30.92.255:16210", false},
		{"172.30.93.5:16210", false},
		{"127.0.0.1:16210", false},
		{"169.254.169.254:16210", false},
		{"[::ffff:172.30.92.5]:16210", false},
		{"peer.invalid:16210", false},
		{"172.30.92.5:80", false},
		{"172.30.92.5:016210", false},
	} {
		if got := composeHandoffPeerAllowed(n, tt.socket, local); got != tt.want {
			t.Errorf("%s eligible = %t; want %t", tt.socket, got, tt.want)
		}
	}
	if composeHandoffPeerAllowed(n, "172.30.92.5:16210", local[:1]) {
		t.Fatal("another private subnet is not this container's management bridge")
	}
}
