package main

import (
	"net"
	"testing"
)

func TestContainerManagementNetworkRequiresBothSocketEndpoints(t *testing.T) {
	allow, e := managementNetworkAdmission("172.30.89.0/24")
	if e != nil {
		t.Fatal(e)
	}
	addr := func(s string) net.Addr {
		a, e := net.ResolveTCPAddr("tcp4", s)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	for _, test := range []struct {
		local, remote string
		want          bool
	}{
		{"172.30.89.2:16666", "172.30.89.1:50000", true},
		{"127.0.0.1:16666", "127.0.0.1:50000", true},
		{"172.30.88.2:16666", "172.30.88.4:50000", false},
		{"172.30.89.2:16666", "172.30.88.4:50000", false},
		{"172.30.88.2:16666", "172.30.89.1:50000", false},
	} {
		if allow(addr(test.local), addr(test.remote)) != test.want {
			t.Fatal(test)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "8.8.8.0/24", "127.0.0.1/32", "172.30.89.2/24", "172.30.89.0/024", "host/24"} {
		if _, e := managementNetworkAdmission(bad); e == nil {
			t.Fatal(bad)
		}
	}
}
