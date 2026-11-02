package core

import (
	"net/netip"
	"testing"
)

func TestHTTPStandardTargetsRetainListenerAndProtocolBoundaries(t *testing.T) {
	for _, network := range []bool{false, true} {
		for _, port := range []string{"80", "443", "19090"} {
			s := Spec{Name: "web", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:" + port}
			if network {
				s = privateSpec()
				s.Kind = "http"
				s.Target = "10.77.0.3:" + port
			}
			if e := validate(s); e != nil {
				t.Errorf("HTTP target %s private=%v: %v", port, network, e)
			}
			s.Kind = "tcp"
			if e := validate(s); port != "19090" && e == nil {
				t.Errorf("low TCP target allowed: %+v", s)
			}
			s.Kind = "udp"
			if e := validate(s); port != "19090" && e == nil {
				t.Errorf("low UDP target allowed: %+v", s)
			}
		}
	}
	for _, port := range []string{"0", "1", "22", "53", "81", "079", "080", "0443", "65536"} {
		s := Spec{Name: "web", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:" + port}
		if e := validate(s); e == nil {
			t.Errorf("unsupported/canonical port accepted %s", port)
		}
	}
	s := privateSpec()
	s.Kind = "http"
	s.Listen = "10.77.0.2:80"
	s.Target = "10.77.0.3:443"
	if e := validate(s); e == nil {
		t.Fatal("low listener accepted")
	}
	s.Listen = "10.77.0.2:18080"
	s.Network.HTTPAuthority = "127.0.0.1:80"
	if e := validate(s); e == nil {
		t.Fatal("low authority accepted")
	}
}

func TestHTTPStandardTargetsCannotBypassManagementGuards(t *testing.T) {
	s := privateSpec()
	s.Kind = "http"
	s.Target = "10.77.0.3:80"
	if e := validateNetworkDeployment(s, false, netip.MustParsePrefix("10.77.0.0/24")); e == nil {
		t.Fatal("low target hid management network")
	}
	for _, port := range []int{80, 443} {
		if port == 443 {
			s.Target = "10.77.0.3:443"
		}
		if e := validateManagementPort(s, port); e == nil {
			t.Fatal("management port allowed", port)
		}
		s.Enabled = true
		if e := validatePrivateManagementChains([]Spec{s}, port); e == nil {
			t.Fatal("management chain ignored low target", port)
		}
	}
	s.Target = "10.77.0.3:80"
	s.Network.TargetCIDR = "10.78.0.0/24"
	if e := validate(s); e == nil {
		t.Fatal("low target escaped approved CIDR")
	}
	s.Target = "8.8.8.8:80"
	s.Network.TargetCIDR = "10.77.0.0/24"
	if e := validate(s); e == nil {
		t.Fatal("public low target allowed")
	}
}

func TestHTTPPathPolicyRemainsVisibleInToolSummary(t *testing.T) {
	s := Spec{Name: "web", Kind: "http", HTTPPathPrefix: "/app", HTTPStripPrefix: true}
	out := SummarizeServices([]Spec{s})
	if len(out) != 1 || out[0].HTTPPathPrefix != "/app" || !out[0].HTTPStripPrefix {
		t.Fatal("tool summary lost route policy", out)
	}
}
