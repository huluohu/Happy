//go:build linux

package main

import (
	"happy.local/happy/internal/server"
	"strings"
	"testing"
)

func TestManagedNamedFRPClientSelectsExactSNIWithoutChangingDial(t *testing.T) {
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17450, TargetPort: 17451, VisitorPort: 17452,
		Token: strings.Repeat("a", 64), VisitorSecret: strings.Repeat("b", 64)}
	for _, role := range []string{"connector", "visitor"} {
		t.Run(role, func(t *testing.T) {
			w := managedFRPVisitor{role: role, binary: "/owned/frpc", digest: strings.Repeat("c", 64)}
			base := p
			if role == "connector" {
				base.VisitorPort = 0
			} else {
				base.TargetPort = 0
			}
			if err := w.validate(base, false); err != nil {
				t.Fatal(err)
			}
			peer, err := parseFRPPeer(w.args(base, "/owned/material"))
			if err != nil {
				t.Fatal(err)
			}
			old := frpPeerClientHeader(peer)
			if !strings.Contains(old, `transport.tls.serverName = "127.0.0.1"`) || strings.Contains(old, "disableCustomTLSFirstByte") {
				t.Fatal("legacy wire changed")
			}
			for _, name := range []string{"a.frp.test", "b.frp.test"} {
				now := base
				now.NamedTLSHost = name
				if err := w.validate(now, false); err != nil {
					t.Fatal(err)
				}
				bound := peer
				if err := bindNamedFRPClientName(&bound, now.NamedTLSHost); err != nil {
					t.Fatal(err)
				}
				raw := frpPeerClientHeader(bound)
				for _, x := range []string{`serverAddr = "127.0.0.1"`, "serverPort = 17450", `transport.tls.serverName = "` + name + `"`, "transport.tls.disableCustomTLSFirstByte = true"} {
					if !strings.Contains(raw, x) {
						t.Fatalf("missing %s", x)
					}
				}
			}
			for _, name := range []string{"127.0.0.1", "a.FRP.test", "*.frp.test", "evil.frp.test\nserverPort=9", "only-label"} {
				bad := base
				bad.NamedTLSHost = name
				if err := w.validate(bad, false); err == nil {
					t.Fatal("invalid host admitted", name)
				}
			}
			remote := base
			remote.NamedTLSHost = "a.frp.test"
			remote.RelayIP = "192.168.10.3"
			if err := w.validate(remote, false); err == nil {
				t.Fatal("named mode escaped owned loopback")
			}
		})
	}
	r := managedFRPVisitor{role: "relay", binary: "/owned/frps", digest: strings.Repeat("c", 64)}
	p.NamedTLSHost = "a.frp.test"
	p.TargetPort = 0
	p.VisitorPort = 0
	if err := r.validate(p, false); err == nil {
		t.Fatal("client SNI field admitted on relay")
	}
}
func TestNamedManagedFRPClientsShareOnlyExplicitDisjointSNI(t *testing.T) {
	a := server.FRPVisitorProfile{NamedTLSHost: "a.frp.test"}
	b := server.FRPVisitorProfile{NamedTLSHost: "b.frp.test"}
	if !differentManagedFRPServices(a, b) || differentManagedFRPServices(a, a) || differentManagedFRPServices(a, server.FRPVisitorProfile{}) {
		t.Fatal("same TLS route/mixed legacy admitted")
	}
	a = server.FRPVisitorProfile{ServiceName: "files"}
	b = server.FRPVisitorProfile{ServiceName: "photos"}
	if !differentManagedFRPServices(a, b) || differentManagedFRPServices(a, a) {
		t.Fatal("legacy shared names changed policy")
	}
}
