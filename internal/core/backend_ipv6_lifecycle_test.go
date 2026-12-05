package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type ipv6CountingListener struct {
	net.Listener
	count *atomic.Int32
}

func (l ipv6CountingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e == nil {
		l.count.Add(1)
	}
	return c, e
}
func ipv6TargetServer(t *testing.T, network, address string, cert tls.Certificate) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	l, e := net.Listen(network, address)
	if e != nil {
		t.Fatal(e)
	}
	count := new(atomic.Int32)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Host) }))
	s.Listener.Close()
	s.Listener = ipv6CountingListener{l, count}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, count
}
func ipv6FrontProbe(t *testing.T, s Spec) (int, string) {
	t.Helper()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	r, _ := http.NewRequest("GET", "http://"+s.Listen+"/owned", nil)
	r.Host = s.HTTPHost
	response, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	b, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(b)
}
func TestBackendDNSIPv6ActualTLSNoFallbackAndRestart(t *testing.T) {
	public, key := frontendSyntheticMaterial(t)
	cert, e := tls.X509KeyPair(public, key)
	if e != nil {
		t.Fatal(e)
	}
	v6, contacts6 := ipv6TargetServer(t, "tcp6", "[::1]:0", cert)
	_, port, _ := net.SplitHostPort(v6.Listener.Addr().String())
	_, contacts4 := ipv6TargetServer(t, "tcp4", "127.0.0.1:"+port, cert)
	var mode atomic.Value
	mode.Store("safe")
	peer := newAliasDNSPeerAt(t, "[::1]:0", func(q dnsmessage.Message, _ bool) []byte {
		switch mode.Load().(string) {
		case "timeout":
			return nil
		case "unsafe":
			return ipv6DNSReply(q, []string{"127.0.0.1", "2001:db8::1"})
		}
		return ipv6DNSReply(q, []string{"127.0.0.1", "::1"})
	})
	g, owner, _ := accessGateway(t)
	s := ipv6Draft(t, peer.addr, "dual", true)
	s.Target = "business.test:" + port
	s.Enabled = true
	s.UpstreamScheme = "https"
	s.TLSRootPEM = string(public)
	_, frontPort, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "business.test:" + frontPort
	apply := func(s Spec, key string) Spec {
		t.Helper()
		p, e := g.Preview(owner, s)
		if e != nil {
			t.Fatal(e)
		}
		j, e := g.Execute(owner, p.ID, key)
		if e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
		return p.After
	}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if contacts4.Load() != 0 || contacts6.Load() != 0 {
		t.Fatal("preview target contact")
	}
	j, e := g.Execute(owner, p.ID, "ipv6-first-enable")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	s = p.After
	if status, body := ipv6FrontProbe(t, s); status != 200 || body != s.Target {
		t.Fatal(status, body)
	}
	if contacts6.Load() < 2 || contacts4.Load() != 0 {
		t.Fatal("wrong family or identity", contacts4.Load(), contacts6.Load())
	}
	state, _ := g.Snapshot(owner)
	if state.Schema != 11 || state.HTTPDiagnostics[s.Name].BackendDNS.Observation.SelectedAddress != "::1" {
		t.Fatal(state.Schema, state.HTTPDiagnostics)
	}
	v6.Close()
	before := contacts4.Load()
	if status, _ := ipv6FrontProbe(t, s); status != 502 {
		t.Fatal(status)
	}
	if contacts4.Load() != before {
		t.Fatal("implicit connection fallback")
	}
	edited := copySpec(s)
	edited.BackendDNS.PreferIPv6 = false
	if _, e := g.Preview(owner, edited); e == nil || e.Error() != "network_change_requires_stop" {
		t.Fatal("active preference changed", e)
	}
	s.Enabled = false
	s = apply(s, "ipv6-stop")
	s.Enabled = true
	s.BackendDNS.PreferIPv6 = false
	s = apply(s, "ipv4-explicit-reapproval")
	if status, body := ipv6FrontProbe(t, s); status != 200 || body != s.Target {
		t.Fatal(status, body)
	}
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	owner, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ipv6-restarted-session")
	if e != nil {
		t.Fatal(e)
	}
	if status, _ := ipv6FrontProbe(t, s); status != 200 {
		t.Fatal(status)
	}
	state, _ = g.Snapshot(owner)
	if state.Schema != 11 || state.HTTPDiagnostics[s.Name].BackendDNS.Observation.SelectedAddress != "127.0.0.1" {
		t.Fatal(state.Schema, state.HTTPDiagnostics)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if inspectRecoveryState(raw).Format != "enrolled" {
		t.Fatal("schema11 not inspectable")
	}
	disk, e := localDecodeState(raw)
	if e != nil {
		t.Fatal(e)
	}
	disk.Schema = 10
	downgraded, _ := json.Marshal(disk)
	if inspectRecoveryState(downgraded).Format != "invalid" {
		t.Fatal("schema10 accepted family authority")
	}
	disk.Schema = 4
	disk.Snapshots = append(disk.Snapshots, ConfigSnapshot{Services: disk.Services})
	disk.Services = nil
	backendDNSSchema(&disk)
	if disk.Schema != 11 {
		t.Fatal("historical family floor", disk.Schema)
	}
	mode.Store("unsafe")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		state, _ = g.Snapshot(owner)
		if state.Runtime[s.Name] == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if state.Runtime[s.Name] != "failed" {
		t.Fatal("unsafe member not latched")
	}
	before = contacts4.Load()
	if status, _ := ipv6FrontProbe(t, s); status != 503 || contacts4.Load() != before {
		t.Fatal("unsafe complete set reached backend", status)
	}
	mode.Store("timeout")
	s.Enabled = false
	s = apply(s, "ipv6-stop-dns-down")
	if s.Enabled || !reflect.DeepEqual(s.BackendDNS.Addresses, []string{"127.0.0.1", "::1"}) {
		t.Fatal(s)
	}
}
func TestBackendIPv6LiteralAndInvalidEndpoints(t *testing.T) {
	base := Spec{Name: "literal6", Kind: "http", Listen: freeAddress(t), Target: "[::1]:19090"}
	if e := validate(base); e != nil {
		t.Fatal("native loopback6 rejected", e)
	}
	for _, raw := range []string{"[::ffff:127.0.0.1]:19090", "[fe80::1%lo0]:19090", "[::]:19090", "[ff02::1]:19090", "[fc00::1]:19090", "[2001:db8::1]:19090", "[0:0:0:0:0:0:0:1]:19090", "[::1]:019090"} {
		s := base
		s.Target = raw
		if validate(s) == nil {
			t.Fatal("unsafe literal accepted", raw)
		}
	}
	s := base
	s.Kind = "tcp"
	if err := validate(s); err != nil {
		t.Fatal("bounded TCP IPv6 rejected", err)
	}
	for _, raw := range []string{"fd42:77::1/64", "fc00::/7", "::/0", "fe80::/10", "::ffff:127.0.0.1/128", "fd42:77::/064"} {
		if _, ok := backendPrivatePrefix(raw); ok {
			t.Fatal("invalid prefix", raw)
		}
	}
	g, owner, _ := accessGateway(t)
	g.managementPort = 19090
	if _, e := g.Preview(owner, base); e == nil || !strings.Contains(e.Error(), "management_port_reserved") {
		t.Fatal("IPv6 management target", e)
	}
}

func TestBackendDNSIPv6InvalidResolverAndFamilyMakeNoQuery(t *testing.T) {
	var queries atomic.Int32
	peer := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte { queries.Add(1); return ipv6DNSReply(q, []string{"::1"}) })
	for _, resolver := range []string{"[fe80::1%lo0]:53", "[::ffff:127.0.0.1]:53", "[::]:53", "[ff02::1]:53", "[fc00::1]:53", "[2001:db8::1]:53", "[0:0:0:0:0:0:0:1]:53", "[::1]:053"} {
		s := ipv6Draft(t, resolver, "ipv6", false)
		if _, e := resolveBackendDNS(context.Background(), s); e == nil {
			t.Fatal("unsafe resolver", resolver)
		}
	}
	for _, family := range []string{"auto", "DUAL", "unknown"} {
		s := ipv6Draft(t, peer.addr, family, false)
		if _, e := resolveBackendDNS(context.Background(), s); e == nil {
			t.Fatal("implicit family", family)
		}
	}
	s := ipv6Draft(t, peer.addr, "ipv6", true)
	if _, e := resolveBackendDNS(context.Background(), s); e == nil {
		t.Fatal("preference outside dual")
	}
	if queries.Load() != 0 {
		t.Fatal("invalid draft caused resolver query")
	}
	g, owner, _ := accessGateway(t)
	s = ipv6Draft(t, peer.addr, "ipv6", false)
	_, port, _ := net.SplitHostPort(peer.addr)
	n, _ := strconv.Atoi(port)
	g.managementPort = n
	if _, e := g.Preview(owner, s); e == nil || !strings.Contains(e.Error(), "management_port_reserved") {
		t.Fatal("resolver management port admitted", e)
	}
	if queries.Load() != 0 {
		t.Fatal("reserved DNS contacted")
	}
}
func TestBackendDNSIPv6IdentityWriteKeepsSchema11(t *testing.T) {
	peer := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte { return ipv6DNSReply(q, []string{"::1"}) })
	g, owner, _ := accessGateway(t)
	s := ipv6Draft(t, peer.addr, "ipv6", false)
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "ipv6-private-schema"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	profile, e := g.PreviewAccountChange(owner, AccountDraft{Operation: "profile", DisplayName: "IPv6 fixture owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteAccountChange(owner, profile.ID, "ipv6-profile-schema"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	disk, e := localDecodeState(raw)
	if e != nil || disk.Schema != 11 || disk.Services[0].BackendDNS.Family != "ipv6" || inspectRecoveryState(raw).Format != "enrolled" {
		t.Fatal(disk.Schema, e)
	}
}

func TestBackendIPv6LiteralChangeRequiresStop(t *testing.T) {
	v4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("owned4")) }))
	defer v4.Close()
	l, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Fatal(e)
	}
	v6 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("owned6")) }))
	v6.Listener.Close()
	v6.Listener = l
	v6.Start()
	defer v6.Close()
	g, owner, _ := accessGateway(t)
	s := Spec{Name: "literal-change", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(v4.URL, "http://"), Enabled: true}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "literal-original"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	changed := s
	changed.Target = l.Addr().String()
	if _, e := g.Preview(owner, changed); e == nil || e.Error() != "network_change_requires_stop" {
		t.Fatal("active literal family changed without transport restart", e)
	}
	s.Enabled = false
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "literal-stop"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	changed.Enabled = true
	p, e = g.Preview(owner, changed)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "literal6-approved"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if status, body := ipv6FrontProbe(t, changed); status != 200 || body != "owned6" {
		t.Fatal(status, body)
	}
}
