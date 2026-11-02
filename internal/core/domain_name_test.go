package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDomainCanonicalProfileAndWireBoundaries(t *testing.T) {
	for raw, want := range map[string]string{"Example.TEST.": "example.test", "例.test": "xn--fsq.test", "faß.test": "xn--fa-hia.test", "XN--FSQ.TEST.": "xn--fsq.test", "e\u0301.test": "xn--9ca.test"} {
		got, e := canonicalBusinessDomain(raw)
		if e != nil || got != want {
			t.Fatalf("%q => %q %v, want %s", raw, got, e, want)
		}
	}
	for _, raw := range []string{"*.test", "*.example.test", "a.*.test", "a..test", ".a.test", "a.test..", "a。test", "ａ.test", "a\u200d.test", "a\u202e.test", "xn--a.test", "127.0.0.1", "127.1", "0x7f.1", "0x7f.0.0.1", "127.0x", "0x7f.0x0", "a.123", "ab--\u212ad.test", "0177.0.0.1", "0x7f000001", "[::1]", "::ffff:127.0.0.1", "a.localhost", "localhost", "https://a.test", "a%2etest", "a_test.test", strings.Repeat("a", 64) + ".test"} {
		if value, e := canonicalBusinessDomain(raw); e == nil {
			t.Fatalf("ambiguous domain accepted %q => %q", raw, value)
		}
	}
	if !wireDomainEqual("XN--FSQ.TEST.", "xn--fsq.test") || wireDomainEqual("例.test", "xn--fsq.test") || wireDomainEqual("xn--fsq.test..", "xn--fsq.test") {
		t.Fatal("wire identity policy")
	}
	if !wireAuthorityEqual("XN--FSQ.TEST.:18080", "xn--fsq.test:18080") || wireAuthorityEqual("xn--fsq.test:018080", "xn--fsq.test:18080") || wireAuthorityEqual("[::ffff:127.0.0.1]:18080", "xn--fsq.test:18080") {
		t.Fatal("wire port/address ambiguity")
	}
}

func TestDomainActualApprovalTLSUpgradeAndRestart(t *testing.T) {
	g, p, _ := accessGateway(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.RequestURI()) }))
	defer upstream.Close()
	listen := freeAddress(t)
	_, port, _ := net.SplitHostPort(listen)
	spec := Spec{Name: "domain-web", Kind: "http", Listen: listen, Target: strings.TrimPrefix(upstream.URL, "http://"), HTTPHost: "例.TEST.:" + port, Enabled: false}
	plan, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if plan.After.HTTPHost != "xn--fsq.test:"+port || plan.Digest != digest(plan.After) {
		t.Fatal("review not canonical", plan.After)
	}
	if j, e := g.Execute(p, plan.ID, "domain-save"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	encoded, _ := json.Marshal(plan)
	var metadata map[string]any
	json.Unmarshal(encoded, &metadata)
	if metadata["httpDomainMode"] != "canonical" {
		t.Fatal("canonical review metadata missing", metadata["httpDomainMode"])
	}
	spec = plan.After
	duplicate := spec
	duplicate.Name = "domain-alias"
	duplicate.HTTPHost = "XN--FSQ.TEST.:" + port
	if _, e := g.Preview(p, duplicate); e == nil {
		t.Fatal("equivalent authority escaped route conflict")
	}
	cert, key := frontendNamedMaterial(t, "xn--fsq.test")
	cp, e := g.PreviewPublicCertificate(p, "domain-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "domain-cert"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	material, e := g.StageFrontendTLSMaterial(p, "domain-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	draft := FrontendTLSDraft{Listen: listen, Enabled: true, Version: state.Version, Certificates: []FrontendTLSCertificateDraft{{Certificate: "domain-cert", MaterialID: material.ID, Hosts: []string{"例.TEST."}}}, HTTPHosts: []string{}, RedirectHosts: []string{"XN--FSQ.TEST."}}
	tp, e := g.PreviewFrontendTLS(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if tp.TLS.Hosts[0] != "xn--fsq.test" || tp.TLS.RedirectHosts[0] != "xn--fsq.test" {
		t.Fatal("SNI review not canonical")
	}
	if _, e = g.ExecuteFrontendTLS(p, tp.ID, "domain-tls"); e != nil {
		t.Fatal(e)
	}
	state, _ = g.Snapshot(p)
	for _, s := range state.Services {
		if s.Name == spec.Name {
			spec = s
		}
	}
	spec.Enabled = true
	sp, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, sp.ID, "domain-enable"); e != nil {
		t.Fatal(e)
	}
	status, h, _ := upgradeWire(t, listen, "XN--FSQ.TEST.:"+port, "GET", "/actual?x=%2B+", "", "")
	if status != 308 || h.Get("Location") != "https://xn--fsq.test:"+port+"/actual?x=%2B+" {
		t.Fatal(status, h)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "XN--FSQ.TEST.", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", listen)
	}}
	defer transport.CloseIdleConnections()
	request, _ := http.NewRequest("GET", "https://xn--fsq.test:"+port+"/actual?x=%2B+", nil)
	request.Host = "XN--FSQ.TEST.:" + port
	response, e := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(request)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != "/actual?x=%2B+" {
		t.Fatal(response.Status, string(body))
	}
	// Duplicate normalized list entries never create multiple aliases to the same authority.
	state, _ = g.Snapshot(p)
	draft.Version = state.Version
	draft.Certificates[0].MaterialID = ""
	draft.RedirectHosts = []string{"例.test", "xn--fsq.test"}
	if _, e = g.PreviewFrontendTLS(p, draft); e == nil {
		t.Fatal("normalized duplicate list accepted")
	}
	path := g.path
	g.Close()
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	after, _ := os.ReadFile(path)
	var oldState, newState diskState
	if json.Unmarshal(before, &oldState) != nil || json.Unmarshal(after, &newState) != nil {
		t.Fatal("invalid persisted JSON")
	}
	if oldState.Schema != newState.Schema || !reflect.DeepEqual(oldState.Services, newState.Services) || !reflect.DeepEqual(oldState.TLSListeners[0].Hosts, newState.TLSListeners[0].Hosts) || !reflect.DeepEqual(oldState.TLSListeners[0].RedirectHosts, newState.TLSListeners[0].RedirectHosts) {
		t.Fatal("load rewrote domain/schema instead of only required TLS lock metadata")
	}

	principal, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "domain-restart")
	if e != nil {
		t.Fatal(e)
	}
	restored, _ := reopened.Snapshot(principal)
	if restored.Schema != 7 {
		t.Fatal("schema downgrade", restored.Schema)
	}
	view, e := reopened.ReadFrontendTLS(principal)
	if e != nil || view.Items[0].Status != "locked" {
		t.Fatal("restart auto-unlocked", view, e)
	}
}

func TestDomainLegacyInvalidACECanStopButNotClone(t *testing.T) {
	g, _, _ := accessGateway(t)
	path := g.path
	g.Close()
	disk, e := load(path)
	if e != nil {
		t.Fatal(e)
	}
	disk.Services = append(disk.Services, Spec{Name: "legacy-domain", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090", HTTPHost: "xn--a.test:18080", Enabled: false})
	_, port, _ := net.SplitHostPort(disk.Services[len(disk.Services)-1].Listen)
	disk.Services[len(disk.Services)-1].HTTPHost = "xn--a.test:" + port
	if e = save(path, disk); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(path)
	old, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("legacy state rewritten")
	}
	p, e := old.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "legacy-domain")
	if e != nil {
		t.Fatal(e)
	}
	spec := disk.Services[len(disk.Services)-1]
	legacyPlan, e := old.Preview(p, spec)
	if e != nil {
		t.Fatal("unchanged legacy authority lost safe editing", e)
	}
	encoded, _ := json.Marshal(legacyPlan)
	var metadata map[string]any
	json.Unmarshal(encoded, &metadata)
	if metadata["httpDomainMode"] != "legacy-retained" {
		t.Fatal("legacy authority falsely canonical", metadata["httpDomainMode"])
	}
	spec.Name = "legacy-clone"
	if _, e = old.Preview(p, spec); e == nil {
		t.Fatal("new invalid ACE permitted through legacy escape")
	}
	if !wireAuthorityEqual("XN--A.TEST:"+port, "xn--a.test:"+port) || wireAuthorityEqual("xn--a.test.:"+port, "xn--a.test:"+port) {
		t.Fatal("legacy wire identity changed")
	}
}

func TestDomainCanonicalManagementAndTargetIsolation(t *testing.T) {
	g, p, _ := accessGateway(t)
	g.managementHost = "xn--fsq.test"
	s := businessHostSpec()
	s.Name = "canonical-manager"
	s.HTTPHost = "例.TEST.:18080"
	s.Enabled = false
	if _, e := g.Preview(p, s); e == nil {
		t.Fatal("canonical alias to management domain accepted")
	}
	s.HTTPHost = "ordinary.test:18080"
	// Native IPv6 loopback is now an explicit backend capability; domain
	// normalization must still reject mapped, unapproved DNS and shorthand forms.
	s.Target = "[::1]:19090"
	if _, e := g.Preview(p, s); e != nil {
		t.Fatal("native IPv6 loopback rejected", e)
	}
	for _, target := range []string{"[::ffff:127.0.0.1]:19090", "例.test:19090", "127.1:19090"} {
		s.Target = target
		if _, e := g.Preview(p, s); e == nil {
			t.Fatal("domain normalization broadened target policy", target)
		}
	}
}

func TestDomainTLSWholeSetDuplicatesPrecedeMaterialLookup(t *testing.T) {
	g, p, _, _, _, draft := frontendSNISetup(t)
	draft.Certificates[0].MaterialID = ""
	draft.Certificates[1].Hosts = []string{"BUSINESS.TEST."}
	_, e := g.PreviewFrontendTLS(p, draft)
	if e == nil || e.Error() != "frontend_tls_hostname_mismatch" {
		t.Fatal("duplicate normalized host must precede missing material", e)
	}
}

func TestDomainLegacyTLSRetainsASCIICaseIdentity(t *testing.T) {
	g, _, _ := accessGateway(t)
	path := g.path
	g.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "legacy") }))
	defer upstream.Close()
	disk, e := load(path)
	if e != nil {
		t.Fatal(e)
	}
	listen := freeAddress(t)
	_, port, _ := net.SplitHostPort(listen)
	spec := Spec{Name: "legacy-case", Kind: "http", Listen: listen, Target: strings.TrimPrefix(upstream.URL, "http://"), HTTPHost: "xn--a.test:" + port, Enabled: false}
	disk.Services = append(disk.Services, spec)
	if e = save(path, disk); e != nil {
		t.Fatal(e)
	}
	old, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	p, e := old.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "legacy-case")
	if e != nil {
		t.Fatal(e)
	}
	cert, key := frontendNamedMaterial(t, "xn--a.test")
	cp, e := old.PreviewPublicCertificate(p, "legacy-case-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = old.Execute(p, cp.ID, "legacy-case-public"); e != nil {
		t.Fatal(e)
	}
	state, _ := old.Snapshot(p)
	material, e := old.StageFrontendTLSMaterial(p, "legacy-case-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	tp, e := old.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: listen, Version: state.Version, Certificate: "legacy-case-cert", MaterialID: material.ID, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = old.ExecuteFrontendTLS(p, tp.ID, "legacy-case-tls"); e != nil {
		t.Fatal(e)
	}
	spec.Enabled = true
	sp, e := old.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = old.Execute(p, sp.ID, "legacy-case-enable"); e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "XN--A.TEST", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", listen)
	}}
	defer transport.CloseIdleConnections()
	request, _ := http.NewRequest("GET", "https://xn--a.test:"+port+"/legacy", nil)
	request.Host = "XN--A.TEST:" + port
	response, e := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(request)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(data) != "legacy" {
		t.Fatal("existing ASCII SNI/Host case identity lost", response.Status, string(data))
	}
}
