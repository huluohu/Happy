package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFRPPeerRoleAndAddressBoundaries(t *testing.T) {
	base := []string{"--role=relay", "--binary=/owned/frps", "--sha256=" + strings.Repeat("1", 64), "--control-ip=192.168.10.3", "--control-port=17441", "--relay-port=17442", "--credentials=/owned/private"}
	form := func(index int, value string) []string {
		a := append([]string(nil), base...)
		a[index] = value
		return a
	}
	for _, args := range [][]string{form(3, "--control-ip=0.0.0.0"), form(3, "--control-ip=169.254.100.1"), form(3, "--control-ip=8.8.8.8"), form(3, "--control-ip=localhost"), form(3, "--control-ip=::1"), form(4, "--control-port=17442"), form(0, "--role=connector"), append(append([]string(nil), base...), "--target-port=17500")} {
		if _, err := parseFRPPeer(args); err == nil {
			t.Fatalf("unexpected admission: %v", args)
		}
	}
	relay, err := parseFRPPeer(base)
	if err != nil {
		t.Fatal(err)
	}
	g := renderFRPPeer(relay)
	for _, v := range []string{`bindAddr = "192.168.10.3"`, `proxyBindAddr = "127.0.0.1"`, `allowPorts = [{ single = 17442 }]`, `maxPortsPerClient = 1`, `transport.tls.force = true`} {
		if !strings.Contains(g, v) {
			t.Fatalf("missing fixed config: %s", v)
		}
	}
	args := append(form(0, "--role=connector"), "--target-port=17443")
	connector, err := parseFRPPeer(args)
	if err != nil {
		t.Fatal(err)
	}
	g = renderFRPPeer(connector)
	for _, v := range []string{`serverAddr = "192.168.10.3"`, `transport.tls.serverName = "192.168.10.3"`, `localIP = "127.0.0.1"`, `localPort = 17443`, `remotePort = 17442`} {
		if !strings.Contains(g, v) {
			t.Fatalf("missing fixed config: %s", v)
		}
	}
	var out bytes.Buffer
	if err := runFRPPeer(context.Background(), args, &out); err == nil || out.Len() != 0 {
		t.Fatal("missing credentials or executable admitted")
	}
}

func TestFRPPeerSTCPRolesUseOnlyVisitorPort(t *testing.T) {
	shared := []string{"--mode=stcp", "--binary=/owned/frp", "--sha256=" + strings.Repeat("1", 64), "--control-ip=192.168.10.3", "--control-port=17441", "--credentials=/owned/private"}
	parse := func(role string, extra ...string) (frpPeer, error) {
		args := append(append([]string(nil), shared...), "--role="+role)
		return parseFRPPeer(append(args, extra...))
	}
	secret := strings.Repeat("a", 64)
	relay, err := parse("relay")
	if err != nil {
		t.Fatal(err)
	}
	cfg := renderSTCPPeer(relay, "", "127.0.0.1:20000", "/private-test-hook")
	if !strings.Contains(cfg, `proxyBindAddr = "127.0.0.1"`) || !strings.Contains(cfg, `ops = ["NewProxy"]`) ||
		strings.Contains(cfg, "secretKey") || strings.Contains(cfg, "remotePort") {
		t.Fatalf("invalid relay duties: %s", cfg)
	}
	connector, err := parse("connector", "--target-port=17443")
	if err != nil {
		t.Fatal(err)
	}
	cfg = renderSTCPPeer(connector, secret, "", "")
	if !strings.Contains(cfg, `type = "stcp"`) || !strings.Contains(cfg, `localPort = 17443`) ||
		strings.Contains(cfg, "remotePort") {
		t.Fatal("connector offered a direct TCP port")
	}
	visitor, err := parse("visitor", "--visitor-port=17444")
	if err != nil {
		t.Fatal(err)
	}
	cfg = renderSTCPPeer(visitor, secret, "", "")
	if !strings.Contains(cfg, `[[visitors]]`) || !strings.Contains(cfg, `bindAddr = "127.0.0.1"`) ||
		!strings.Contains(cfg, `bindPort = 17444`) || strings.Contains(cfg, "localPort") {
		t.Fatal("visitor has incorrect bind or routing")
	}
	if _, err = parse("relay", "--relay-port=17442"); err == nil {
		t.Fatal("STCP relay admitted a data port")
	}
	if _, err = parse("connector", "--target-port=17443", "--visitor-port=17444"); err == nil {
		t.Fatal("connector admitted visitor listener")
	}
}

func TestFRPPeerSTCPAdmissionIsTypeAndNameBound(t *testing.T) {
	const path = "/fixture-gate"
	valid := strings.Repeat("a", 64)
	for _, test := range []struct {
		typ, name, port, secret string
		allow                   bool
	}{
		{"stcp", frpSTCPProxyName, "0", valid, true},
		{"tcp", frpSTCPProxyName, "0", valid, false},
		{"udp", frpSTCPProxyName, "0", valid, false},
		{"stcp", "other-name", "0", valid, false},
		{"stcp", frpSTCPProxyName, "17442", valid, false},
		{"stcp", frpSTCPProxyName, "0", "weak", false},
	} {
		body := `{"op":"NewProxy","version":"0.1.0","content":{"proxy_name":"` + test.name +
			`","proxy_type":"` + test.typ + `","remote_port":` + test.port + `,"sk":"` + test.secret + `"}}`
		req := httptest.NewRequest(http.MethodPost, path+"?op=NewProxy&version=0.1.0", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		privateFRPAdmissionHandler(path, false)(w, req)
		got := w.Body.String()
		if w.Code != http.StatusOK || test.allow != strings.Contains(got, `"reject":false`) || strings.Contains(got, test.secret) {
			t.Fatalf("wrong result for %s: %s", test.typ, got)
		}
	}
}

func TestFRPPeerLinkHealthProfilesPreserveTrustAndChooseOnlyPinnedIntervals(t *testing.T) {
	base := []string{"--role=connector", "--binary=/owned/frpc", "--sha256=" + strings.Repeat("1", 64), "--control-ip=192.168.10.3", "--control-port=17441", "--relay-port=17442", "--target-port=17443", "--credentials=/owned/private"}
	for _, tt := range []struct {
		flag string
		fast bool
	}{{"", true}, {"fast", true}, {"standard", false}} {
		args := append([]string(nil), base...)
		if tt.flag != "" {
			args = append(args, "--link-health="+tt.flag)
		}
		p, err := parseFRPPeer(args)
		if err != nil {
			t.Fatal(tt.flag, err)
		}
		for _, role := range []string{"relay", "connector", "visitor"} {
			p.role = role
			raw := renderSTCPPeer(p, strings.Repeat("a", 64), "127.0.0.1:20000", "/test-only")
			if strings.Contains(raw, "transport.tcpMuxKeepaliveInterval = 2") != tt.fast ||
				!strings.Contains(raw, `transport.tls.trustedCaFile = "ca.pem"`) {
				t.Fatal(tt.flag, role, "wrong health or TLS policy")
			}
		}
	}
	for _, invalid := range []string{"", "disabled", "5", "Fast", "fast\nfalse"} {
		if _, err := parseFRPPeer(append(append([]string(nil), base...), "--link-health="+invalid)); err == nil {
			t.Fatalf("unsafe/unknown profile accepted: %q", invalid)
		}
	}
}

func TestFRPXTCPVisitorIsExplicitAndLoopbackScoped(t *testing.T) {
	base := []string{"--mode=xtcp-local", "--binary=/owned/frp", "--sha256=" + strings.Repeat("1", 64), "--control-ip=127.0.0.1", "--control-port=17441", "--credentials=/owned/private"}
	parse := func(role string, extra ...string) (frpPeer, error) {
		return parseFRPPeer(append(append(append([]string(nil), base...), "--role="+role), extra...))
	}
	secret := strings.Repeat("b", 64)
	visitor, err := parse("visitor", "--visitor-port=17442", "--stun-port=17443")
	if err != nil {
		t.Fatal(err)
	}
	cfg := renderXTCPPeer(visitor, secret, "", "")
	for _, want := range []string{`type = "xtcp"`, `natHoleStunServer = "127.0.0.1:17443"`, `fallbackTo = "happy-peer-fallback"`, `fallbackTimeoutMs = 3500`, `natTraversal.disableAssistedAddrs = true`, `bindPort = -1`} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for _, change := range []struct {
		role  string
		flags []string
	}{
		{"visitor", []string{"--visitor-port=17442"}},
		{"visitor", []string{"--visitor-port=17442", "--stun-port=17442"}},
		{"relay", []string{"--stun-port=17443"}},
		{"relay", []string{"--relay-port=17443"}},
		{"connector", []string{"--target-port=17442"}},
	} {
		if _, err := parse(change.role, change.flags...); err == nil {
			t.Fatal("ambiguous role admitted", change)
		}
	}
	base[3] = "--control-ip=192.168.10.3"
	if _, err := parse("relay"); err == nil {
		t.Fatal("experimental XTCP accepted a non-loopback relay")
	}
}

func TestFRPXTCPAdmissionAllowsOnlyNamedPrivatePair(t *testing.T) {
	const path = "/fixture-xtcp"
	valid := strings.Repeat("a", 64)
	for _, tp := range []struct {
		typ, name, port string
		ok              bool
	}{
		{"xtcp", frpXTCPProxyName, "0", true},
		{"stcp", frpSTCPProxyName, "0", true},
		{"xtcp", frpSTCPProxyName, "0", false},
		{"stcp", frpXTCPProxyName, "0", false},
		{"tcp", frpXTCPProxyName, "0", false},
		{"xtcp", frpXTCPProxyName, "17442", false},
	} {
		body := `{"op":"NewProxy","version":"0.1.0","content":{"proxy_name":"` + tp.name +
			`","proxy_type":"` + tp.typ + `","remote_port":` + tp.port + `,"sk":"` + valid + `"}}`
		req := httptest.NewRequest(http.MethodPost, path+"?op=NewProxy&version=0.1.0", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		privateFRPAdmissionHandler(path, true)(w, req)
		if w.Code != http.StatusOK || tp.ok != strings.Contains(w.Body.String(), `"reject":false`) {
			t.Fatalf("wrong admission for %v: %s", tp, w.Body.String())
		}
		if tp.ok && tp.typ == "xtcp" {
			forbidden := httptest.NewRequest(http.MethodPost, path+"?op=NewProxy&version=0.1.0", strings.NewReader(body))
			forbidden.Header.Set("Content-Type", "application/json")
			legacy := httptest.NewRecorder()
			privateFRPAdmissionHandler(path, false)(legacy, forbidden)
			if !strings.Contains(legacy.Body.String(), `"reject":true`) {
				t.Fatal("legacy STCP gate unexpectedly widened")
			}
		}
	}
}
