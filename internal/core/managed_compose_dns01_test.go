package core

import (
	"net/netip"
	"testing"
)

func TestManagedComposeRenewalRoutingPreflight(t *testing.T) {
	g := &Gateway{managementPort: 16666, managementNetwork: netip.MustParsePrefix("172.30.92.0/24")}
	base := []Spec{
		{Name: "apex", Kind: "http", Listen: "127.0.0.1:18443", HTTPHost: "owned.test:18443", Target: "127.0.0.1:18081", Enabled: true, FrontendProtocol: "https"},
		{Name: "child", Kind: "http", Listen: "127.0.0.1:18443", HTTPHost: "photo.owned.test:18443", Target: "127.0.0.1:18082", Enabled: true, FrontendProtocol: "https"},
	}
	cfg := composePairDisk{Listen: "127.0.0.1:18443", Apex: "owned.test", Child: "photo.owned.test"}
	g.state.Services = append(append([]Spec{}, base...), Spec{Name: "other", Listen: "127.0.0.1:18444"})
	routes, err := g.composePairRoutesLocked(cfg)
	if err != nil || len(routes) != 2 || routes["apex"] == routes["child"] {
		t.Fatalf("valid exact paired routes were refused: %v", err)
	}
	for _, changed := range []func(*Spec){
		func(s *Spec) { s.Target = "127.0.0.1:16666" },
		func(s *Spec) { s.Target = "127.0.0.1:18443" },
		func(s *Spec) { s.Target = base[0].Target },
		func(s *Spec) { s.Target = "172.30.92.4:18082" },
		func(s *Spec) { s.HTTPHost = "*.owned.test:18443" },
		func(s *Spec) { s.FrontendProtocol = "http" },
		func(s *Spec) { s.WebSocket = true },
		func(s *Spec) { s.Enabled = false },
	} {
		g.state.Services = append([]Spec{}, base...)
		changed(&g.state.Services[1])
		if _, err := g.composePairRoutesLocked(cfg); err == nil {
			t.Fatal("changed routing was accepted")
		}
	}
	g.state.Services = append(append([]Spec{}, base...), Spec{Name: "extra", Listen: cfg.Listen})
	if _, err := g.composePairRoutesLocked(cfg); err == nil {
		t.Fatal("an additional route on the same listener was accepted")
	}
}
