//go:build linux

package core

import (
	"net/netip"
	"testing"
)

func TestContainerCertificateReceiverConfinesBothSocketEndpoints(t *testing.T) {
	network := netip.MustParsePrefix("172.31.96.0/24")
	c := managedTLSReceiver{network: network}
	for _, check := range []struct {
		local, remote string
		want          bool
	}{
		{"127.0.0.1:16210", "127.0.0.1:43210", true},
		{"172.31.96.4:16210", "172.31.96.8:43210", true},
		{"172.31.96.4:16210", "172.31.97.8:43210", false},
		{"172.31.97.4:16210", "172.31.96.8:43210", false},
		{"172.31.96.4:16210", "127.0.0.1:43210", false},
		{"127.0.0.2:16210", "127.0.0.1:43210", false},
		{"0.0.0.0:16210", "172.31.96.8:43210", false},
		{"172.31.96.4:16210", "[::ffff:172.31.96.8]:43210", false},
		{"172.31.96.4:16210", "not-a-socket", false},
	} {
		if allowed := managedReceiverSocketAllowed(network, check.local, check.remote); allowed != check.want {
			t.Fatalf("socket policy for %s from %s: %t", check.local, check.remote, allowed)
		}
	}
	for _, denied := range []string{"0.0.0.0:16210", "127.0.0.2:16210", "172.31.97.8:16210", "8.8.8.8:16210", "172.31.96.5:80"} {
		if c.bindAllowed(denied) {
			t.Fatalf("outside listener was eligible: %s", denied)
		}
	}
	if !c.bindAllowed("127.0.0.1:16210") || !c.bindAllowed("172.31.96.4:16210") {
		t.Fatal("existing private socket policy was not retained")
	}
}
