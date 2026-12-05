package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type visitorReturnGatewayFixture struct {
	g         *Gateway
	p         Principal
	s         Spec
	cert, key []byte
	client    *http.Client
	upstream  returnWireRecorder
	artifacts []any
}

func (v *visitorReturnGatewayFixture) commit(t *testing.T, s Spec) Spec {
	t.Helper()
	plan, e := v.g.Preview(v.p, s)
	if e != nil {
		t.Fatal("Preview", s.Name, e)
	}
	job, e := v.g.Execute(v.p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal("Execute", s.Name, job, e)
	}
	v.artifacts = append(v.artifacts, plan, job)
	return plan.After
}
func (v *visitorReturnGatewayFixture) authorize(t *testing.T, s Spec) Spec {
	t.Helper()
	stage, e := v.g.StageBusinessAuth(v.p, s.Name, "visitor", returnTLSSecret)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := v.g.PreviewBusinessAuth(v.p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	job, e := v.g.Execute(v.p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal("business auth commit", job, e)
	}
	v.artifacts = append(v.artifacts, stage, plan, job)
	return plan.After
}
func (v *visitorReturnGatewayFixture) installTLS(t *testing.T, s Spec) Spec {
	t.Helper()
	state, e := v.g.Snapshot(v.p)
	if e != nil {
		t.Fatal(e)
	}
	material, e := v.g.StageFrontendTLSMaterial(v.p, "return-gateway-cert", state.Version, v.key)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := v.g.PreviewFrontendTLS(v.p, FrontendTLSDraft{Listen: s.Listen, Certificate: "return-gateway-cert", MaterialID: material.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	job, e := v.g.ExecuteFrontendTLS(v.p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal("TLS commit", job, e)
	}
	v.artifacts = append(v.artifacts, material, plan, job)
	state, e = v.g.Snapshot(v.p)
	if e != nil {
		t.Fatal(e)
	}
	for _, current := range state.Services {
		if current.Name == s.Name {
			return current
		}
	}
	t.Fatal("committed service missing")
	return Spec{}
}

// Actual identity, public certificate, disabled service reservation, protected
// material staging, TLS Preview/Execute and business-auth Preview/Execute chain.
// No map editing creates or revokes the product authority in these tests.
func newVisitorReturnGatewayFixture(t *testing.T, kind string) *visitorReturnGatewayFixture {
	t.Helper()
	g, p := credentialGateway(t)
	v := &visitorReturnGatewayFixture{g: g, p: p}
	v.cert, v.key = frontendNamedMaterialLifetime(t, "business.test", time.Hour, "other.business.test")
	cp, e := g.PreviewPublicCertificate(p, "return-gateway-cert", string(v.cert), true)
	if e != nil {
		t.Fatal(e)
	}
	cj, e := g.Execute(p, cp.ID, NewID())
	if e != nil || cj.Status != "succeeded" {
		t.Fatal(cj, e)
	}
	v.artifacts = append(v.artifacts, cp, cj)
	current, e := g.AccessLogPolicy(p)
	if e != nil {
		t.Fatal(e)
	}
	lp, e := g.PreviewAccessLog(p, current.Version, AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 64})
	if e != nil {
		t.Fatal(e)
	}
	lr, e := g.ExecuteAccessLog(p, lp.ID, NewID())
	if e != nil {
		t.Fatal(e)
	}
	v.artifacts = append(v.artifacts, lp, lr)
	s := Spec{Name: "return-gateway", Kind: "http", Listen: freeAddress(t), HTTPPathPrefix: "/site", HTTPStripPrefix: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	if kind == "static" {
		s = staticSpec(t, g, "return-gateway-site")
		s.Name = "return-gateway"
		s.Enabled = false
		s.HTTPPathPrefix = "/site"
		s.HTTPStripPrefix = true
		s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}
		s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
		dir := filepath.Join(filepath.Dir(g.path), "sites", "return-gateway-site", "deep")
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "report.txt"), []byte(returnTLSAsset), 0600); e != nil {
			t.Fatal(e)
		}
	} else {
		s.Target = returnTLSUpstream(t, &v.upstream, 1)
		if kind == "pool" {
			s.BackendPool = &BackendPoolPolicy{Mode: "round-robin", HealthPath: "/health", IntervalSeconds: 60, TimeoutMillis: 1000, Targets: []BackendTarget{{Target: returnTLSUpstream(t, &v.upstream, 2)}}}
		}
	}
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = net.JoinHostPort("business.test", port)
	s = v.commit(t, s)
	s = v.installTLS(t, s)
	s.Enabled = true
	s = v.authorize(t, s)
	v.s = s
	v.client = returnTrustedClient(t, v.cert, s.Listen)
	g.mu.Lock()
	f := g.forwards[s.Name]
	h := g.httpListeners[s.Listen]
	b := g.businessAuthRuntimes[s.Name]
	g.mu.Unlock()
	if f == nil || h == nil || b == nil || h.frontendTLS.Load() == nil || h.frontendTLS.Load().provider == nil || !h.frontendTLS.Load().live(time.Now()) || !b.valid() {
		t.Fatal("committed authority chain unavailable")
	}
	if kind == "pool" {
		waitPoolCode(t, f, 0, "healthy")
		waitPoolCode(t, f, 1, "healthy")
	}
	return v
}
func (v *visitorReturnGatewayFixture) call(t *testing.T, method, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	return visitorTLSCall(t, v.client, v.s.HTTPHost, method, path, form, nil)
}
func (v *visitorReturnGatewayFixture) form(t *testing.T, target string) (string, url.Values, string) {
	t.Helper()
	res, body := v.call(t, "GET", target, nil)
	visitorTLSStatus(t, res, body, 401, "required")
	returnNoDisclosure(t, res, body, "PRIVATE_RETURN_QUERY", returnTLSQuery, returnTLSAsset)
	link, ri := returnIntentLink(t, body)
	res, body = v.call(t, "GET", link, nil)
	visitorTLSStatus(t, res, body, 200, "login")
	returnNoDisclosure(t, res, body, "PRIVATE_RETURN_QUERY", returnTLSQuery)
	action, form := returnNativeForm(t, body, "login", "auth-form")
	if form.Get("ri") != ri {
		t.Fatal("Gateway HTML lost intent")
	}
	returnProofFields(form)
	return action, form, link
}
func (v *visitorReturnGatewayFixture) assertPrivate(t *testing.T, ri, target string) {
	t.Helper()
	state, e := v.g.Snapshot(v.p)
	if e != nil {
		t.Fatal(e)
	}
	public, e := v.g.PublicState(v.p)
	if e != nil {
		t.Fatal(e)
	}
	if e = v.g.accessLogs.flush(); e != nil {
		t.Fatal(e)
	}
	logs, e := v.g.QueryAccessLog(v.p, AccessLogQuery{})
	if e != nil {
		t.Fatal(e)
	}
	v.g.mu.Lock()
	f := v.g.forwards[v.s.Name]
	v.g.mu.Unlock()
	var diagnostic any
	if f != nil {
		diagnostic = f.httpDiagnostics()
	}
	raw, e := json.Marshal([]any{state, public, logs, diagnostic, v.artifacts})
	if e != nil {
		t.Fatal(e)
	}
	persisted, e := os.ReadFile(v.g.path)
	if e != nil {
		t.Fatal(e)
	}
	access, e := os.ReadFile(v.g.accessLogs.path)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{ri, target, returnTLSQuery, "PRIVATE_RETURN_QUERY", returnTLSSecret} {
		for _, data := range [][]byte{raw, persisted, access} {
			if strings.Contains(string(data), secret) {
				t.Fatal("private return data entered public/persisted state or Happy logs")
			}
		}
	}
	if len(logs.Entries) == 0 {
		t.Fatal("privacy check had no actual access-log evidence")
	}
}
func TestBusinessAuthReturnGatewayLifecycle(t *testing.T) {
	for _, kind := range []string{"static", "single", "pool"} {
		t.Run(kind, func(t *testing.T) {
			v := newVisitorReturnGatewayFixture(t, kind)
			target := "/site/deep/report.txt?" + returnTLSQuery
			action, form, _ := v.form(t, target)
			v.assertPrivate(t, form.Get("ri"), target)
			res, body := v.call(t, "POST", action, form)
			visitorTLSStatus(t, res, body, 303, "")
			visitorTLSCookie(t, res, "/site", false)
			if res.Header.Get("Location") != target || body != "" || len(v.upstream.all()) != 0 {
				t.Fatal("committed Gateway rewrote target/dispatched before GET")
			}
			res, body = v.call(t, "GET", res.Header.Get("Location"), nil)
			visitorTLSStatus(t, res, body, 200, "")
			if body != returnTLSAsset {
				t.Fatal("committed deep content missing")
			}
			if kind != "static" {
				obs := v.upstream.all()
				if len(obs) != 1 || obs[0].Method != "GET" || obs[0].Path != "/deep/report.txt" || obs[0].Query != returnTLSQuery || obs[0].Cookie != "" || obs[0].Authorization != "" {
					t.Fatalf("Gateway upstream=%+v", obs)
				}
			}
			v.assertPrivate(t, form.Get("ri"), target)
			v.g.RevokeAccountSession(v.p)
			res, body = v.call(t, "GET", target, nil)
			visitorTLSStatus(t, res, body, 200, "")
			if body != returnTLSAsset {
				t.Fatal("management logout revoked committed visitor grant")
			}
			anonymous := *v.client
			anonymous.Jar = nil
			res, body = visitorTLSCall(t, &anonymous, v.s.HTTPHost, "GET", target, nil, nil)
			visitorTLSStatus(t, res, body, 401, "required")
			link, _ := returnIntentLink(t, body)
			// The established business cookie sees its own independent continue/logout
			// native forms. Continuation must not create or renew a cookie.
			res, body = v.call(t, "GET", link, nil)
			visitorTLSStatus(t, res, body, 200, "session")
			action, cont := returnNativeForm(t, body, "session", "continue-form")
			_, logout := returnNativeForm(t, body, "session", "auth-form")
			if cont.Get("csrf") == logout.Get("csrf") || cont.Get("ri") == "" || cont.Get("ri") != logout.Get("ri") {
				t.Fatal("native purpose pair not independent")
			}
			before := len(v.upstream.all())
			res, body = v.call(t, "POST", action, cont)
			visitorTLSStatus(t, res, body, 303, "")
			if res.Header.Get("Location") != target || len(res.Cookies()) != 0 || len(v.upstream.all()) != before {
				t.Fatal("continue renewed session/dispatched")
			}
			res, body = v.call(t, "GET", res.Header.Get("Location"), nil)
			visitorTLSStatus(t, res, body, 200, "")
			t.Logf("actual Gateway %s: committed identity/certificate/material/TLS/business authorization; 401 -> form -> 303 -> exact GET; management logout preserves session and continue", kind)
		})
	}
}

// A distinct, public HTTPS listener demonstrates the affected-listener fence,
// not an impossible claim that WriteBlocked preserves business-auth runtimes.
func (v *visitorReturnGatewayFixture) independent(t *testing.T) func() {
	t.Helper()
	// Open and retain the upstream socket first. If its ephemeral address
	// were chosen after freeAddress closed its probe, the test could
	// accidentally assign the listener and target the same port.
	target := returnTLSUpstream(t, &returnWireRecorder{}, 9)
	s := Spec{Name: "independent-public", Kind: "http", Listen: freeAddress(t), Target: target}
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = net.JoinHostPort("business.test", port)
	s = v.commit(t, s)
	s = v.installTLS(t, s)
	s.Enabled = true
	s = v.commit(t, s)
	client := returnTrustedClient(t, v.cert, s.Listen)
	return func() {
		t.Helper()
		res, e := client.Get("https://" + s.HTTPHost + "/independent")
		if e != nil {
			t.Fatal("unaffected independent HTTPS listener", e)
		}
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || res.StatusCode != 200 || string(body) != returnTLSAsset {
			t.Fatal("independent service changed", res.Status, e)
		}
	}
}
func (v *visitorReturnGatewayFixture) rejected(t *testing.T, action string, form url.Values, allowDisconnected bool, want int) {
	t.Helper()
	before := len(v.upstream.all())
	r, e := http.NewRequest("POST", "https://"+v.s.HTTPHost+action, strings.NewReader(form.Encode()))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+v.s.HTTPHost)
	res, e := v.client.Do(r)
	if e != nil {
		if !allowDisconnected {
			t.Fatal("unexpected TLS request failure", e)
		}
		var op *net.OpError
		if (!errors.As(e, &op) && !errors.Is(e, io.EOF) && !errors.Is(e, io.ErrUnexpectedEOF)) || op != nil && op.Timeout() {
			t.Fatal("not a transport fence", e)
		}
		t.Logf("old return POST transport fenced: %v", e)
	} else {
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || res.StatusCode != want || res.Header.Get("Location") != "" || len(res.Cookies()) != 0 || strings.Contains(string(body), "PRIVATE_RETURN_QUERY") {
			t.Fatal("old return grant survived", res.Status, string(body), e)
		}
		t.Logf("old return POST status=%d, no Location/cookie", res.StatusCode)
	}
	if len(v.upstream.all()) != before {
		t.Fatal("revoked return accessed upstream")
	}
}

func TestBusinessAuthReturnGatewayRevocation(t *testing.T) {
	for _, mode := range []string{"disable", "credential-generation", "restart", "deeper-owner-add", "deeper-owner-remove", "other-host-add", "other-host-remove", "writeblocked-intent", "unknown-terminal-before", "unknown-terminal-after"} {
		t.Run(mode, func(t *testing.T) {
			v := newVisitorReturnGatewayFixture(t, "single")
			independent := v.independent(t)
			independent()
			target := "/site/deep/report.txt?" + returnTLSQuery
			var sibling Spec
			if strings.HasSuffix(mode, "remove") {
				sibling = copySpec(v.s)
				sibling.Name = "sibling"
				sibling.HTTPAuth = nil
				sibling.HTTPPathPrefix = "/site/deeper"
				sibling.Enabled = true
				if strings.HasPrefix(mode, "other-host") {
					// A distinct Host is a disabled reservation: the existing
					// TLS policy does not authorize a new active SNI mapping.
					sibling.Enabled = false
					_, port, _ := net.SplitHostPort(v.s.HTTPHost)
					sibling.HTTPHost = net.JoinHostPort("other.business.test", port)
					sibling.HTTPPathPrefix = "/"
				}
				sibling = v.commit(t, sibling)
			}
			action, form, link := v.form(t, target)
			before := len(v.upstream.all())
			want := 503
			disconnect := false
			switch mode {
			case "disable":
				stopped := copySpec(v.s)
				stopped.Enabled = false
				v.commit(t, stopped)
				disconnect = true
			case "credential-generation":
				plan, e := v.g.PreviewAccountCredential(v.p, AccountDraft{Operation: "password", TargetID: v.p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret)
				if e != nil {
					t.Fatal(e)
				}
				job, e := v.g.ExecuteAccountChange(v.p, plan.ID, NewID())
				if e != nil || job.Status != "succeeded" {
					t.Fatal(job, e)
				}
				if v.g.CheckPrincipal(v.p) == nil {
					t.Fatal("old management generation not revoked")
				}
			case "restart":
				path := v.g.path
				v.g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(reopened.Close)
				fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "return-restart")
				if e != nil {
					t.Fatal(e)
				}
				state, e := reopened.ReadFrontendTLS(fresh)
				if e != nil || len(state.Items) != 2 {
					t.Fatal("restarted TLS state", e)
				}
				for _, item := range state.Items {
					if item.Status != "locked" {
						t.Fatal("RAM TLS material restored", item)
					}
				}
				if len(reopened.businessAuthRuntimes) != 0 {
					t.Fatal("restart retained business authority")
				}
				disconnect = true
			case "deeper-owner-add", "other-host-add":
				sibling = copySpec(v.s)
				sibling.Name = "sibling"
				sibling.HTTPAuth = nil
				sibling.Enabled = true
				sibling.HTTPPathPrefix = "/site/deep"
				if mode == "other-host-add" {
					sibling.Enabled = false
					_, port, _ := net.SplitHostPort(v.s.HTTPHost)
					sibling.HTTPHost = net.JoinHostPort("other.business.test", port)
					sibling.HTTPPathPrefix = "/"
				}
				v.commit(t, sibling)
				want = 410
			case "deeper-owner-remove", "other-host-remove":
				// Stop the real sibling, then move its disabled reservation to a
				// distinct listener. Gateway publication removes the original owner.
				sibling.Enabled = false
				sibling = v.commit(t, sibling)
				sibling.Listen = freeAddress(t)
				_, port, _ := net.SplitHostPort(sibling.Listen)
				host := "business.test"
				if mode == "other-host-remove" {
					host = "other.business.test"
				}
				sibling.HTTPHost = net.JoinHostPort(host, port)
				v.commit(t, sibling)
				want = 410
			case "writeblocked-intent", "unknown-terminal-before", "unknown-terminal-after":
				staged, e := v.g.StageBusinessAuth(v.p, v.s.Name, "visitor", returnTLSSecret)
				if e != nil {
					t.Fatal(e)
				}
				plan, e := v.g.PreviewBusinessAuth(v.p, v.s, staged.ID)
				if e != nil {
					t.Fatal(e)
				}
				at := 3
				if mode == "writeblocked-intent" {
					at = 1
				}
				v.g.writer = &failingWriter{path: v.g.path, at: at, after: mode == "unknown-terminal-after"}
				_, e = v.g.Execute(v.p, plan.ID, "return-fault")
				if e == nil || e.Error() != "outcome_unknown" {
					t.Fatal("expected real persistence failure", e)
				}
				// WriteBlocked deliberately fences identity-backed management reads,
				// too. Observe the resulting state under its lock; do not edit it.
				if _, e = v.g.Snapshot(v.p); e == nil || e.Error() != "unauthorized" {
					t.Fatal("writeblocked management read was not fenced", e)
				}
				v.g.mu.Lock()
				blocked := v.g.state.WriteBlocked
				jobs := append([]Job(nil), v.g.state.Jobs...)
				runtimes := len(v.g.businessAuthRuntimes)
				v.g.mu.Unlock()
				if !blocked || runtimes != 0 {
					t.Fatal("missing WriteBlocked/runtime fence")
				}
				if _, e = v.g.StageBusinessAuth(v.p, v.s.Name, "visitor", returnTLSSecret); e == nil {
					t.Fatal("writeblocked restaging allowed")
				}
				if mode != "writeblocked-intent" {
					found := false
					for _, receipt := range jobs {
						if receipt.PlanID == plan.ID {
							found = true
							if receipt.Status != "unknown" || receipt.Code != "persistence_uncertain" {
								t.Fatal("terminal unknown receipt", receipt)
							}
						}
					}
					if !found {
						t.Fatal("terminal unknown receipt missing")
					}
					if _, e = v.g.Execute(v.p, plan.ID, "return-fault"); e == nil || e.Error() != "unauthorized" {
						t.Fatal("blocked management retry", e)
					}
				}
				disconnect = true
			}
			v.rejected(t, action, form, disconnect, want)
			if len(v.upstream.all()) != before {
				t.Fatal("lifecycle dispatch occurred")
			}
			if want == 410 {
				res, body := v.call(t, "GET", link, nil)
				visitorTLSStatus(t, res, body, 410, "return-unavailable")
				if strings.Contains(body, `id="auth-form"`) {
					t.Fatal("unavailable intent has auth POST")
				}
			}
			if mode != "restart" {
				independent()
			}
			t.Logf("actual Gateway lifecycle=%s; stale return cannot redirect or contact upstream; dispatch delta=0", mode)
		})
	}
}

func TestBusinessAuthReturnTLSPoolNoRetry(t *testing.T) {
	v := newVisitorReturnTLSFixture(t, "pool", "/", false)
	target := "/disconnect?" + returnTLSQuery
	res, body := v.call(t, "GET", target, nil, nil)
	visitorTLSStatus(t, res, body, 401, "required")
	link, _ := returnIntentLink(t, body)
	res, body = v.call(t, "GET", link, nil, nil)
	visitorTLSStatus(t, res, body, 200, "login")
	action, form := returnNativeForm(t, body, "login", "auth-form")
	returnProofFields(form)
	res, body = v.call(t, "POST", action, form, nil)
	visitorTLSStatus(t, res, body, 303, "")
	if len(v.upstream.all()) != 0 {
		t.Fatal("POST dispatched")
	}
	res, body = v.call(t, "GET", res.Header.Get("Location"), nil, nil)
	visitorTLSStatus(t, res, body, 502, "")
	obs := v.upstream.all()
	if len(obs) != 1 || obs[0].Method != "GET" || obs[0].Path != "/disconnect" || obs[0].Query != returnTLSQuery {
		t.Fatal("failed returned GET retried across members", obs)
	}
	t.Log(fmt.Sprintf("failed final GET contacts only member %d once", obs[0].Member))
}

// Unlike the reservation-only cases above, these explicitly approve both TLS
// identities before activating another Host. No SAN implies approval by itself.
func TestBusinessAuthReturnGatewayActiveHostPolicy(t *testing.T) {
	for _, mode := range []string{"add", "remove"} {
		t.Run(mode, func(t *testing.T) {
			v := newVisitorReturnGatewayFixture(t, "single")
			independent := v.independent(t)
			independent()
			var otherRequests returnWireRecorder
			sibling := copySpec(v.s)
			sibling.Name = "active-other-host"
			sibling.HTTPAuth = nil
			sibling.HTTPPathPrefix = "/"
			sibling.HTTPStripPrefix = false
			sibling.Target = returnTLSUpstream(t, &otherRequests, 2)
			sibling.Enabled = false
			_, port, _ := net.SplitHostPort(v.s.Listen)
			sibling.HTTPHost = net.JoinHostPort("other.business.test", port)
			sibling = v.commit(t, sibling)
			// The normal typed material/TLS Preview/Execute flow approves the complete
			// rule-derived Host set, including the disabled reservation. Mint only after
			// this real policy change, so activation/removal is the invalidating event.
			v.s = v.installTLS(t, v.s)
			view, e := v.g.ReadFrontendTLS(v.p)
			if e != nil {
				t.Fatal(e)
			}
			approved := false
			for _, item := range view.Items {
				if item.Listen == v.s.Listen && len(item.Hosts) == 2 && item.Hosts[0] == "business.test" && item.Hosts[1] == "other.business.test" {
					approved = true
				}
			}
			if !approved {
				t.Fatal("actual two-Host TLS approval missing")
			}
			otherClient := returnTrustedClient(t, v.cert, v.s.Listen)
			transport := otherClient.Transport.(*http.Transport)
			transport.TLSClientConfig = transport.TLSClientConfig.Clone()
			transport.TLSClientConfig.ServerName = "other.business.test"
			fetchOther := func(want int) {
				t.Helper()
				res, e := otherClient.Get("https://" + sibling.HTTPHost + "/live-owner")
				if e != nil {
					t.Fatal("verified other-Host TLS request", e)
				}
				body, e := io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil || res.StatusCode != want || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.ServerName != "other.business.test" {
					t.Fatal("other-Host TLS/status", res.Status, e)
				}
				if want == 200 && string(body) != returnTLSAsset {
					t.Fatal("active other-Host content missing")
				}
			}
			if mode == "remove" {
				sibling.Enabled = true
				sibling = v.commit(t, sibling)
				fetchOther(200)
			}
			target := "/site/deep/report.txt?" + returnTLSQuery
			action, form, link := v.form(t, target)
			if mode == "add" {
				sibling.Enabled = true
				sibling = v.commit(t, sibling)
				fetchOther(200)
			} else {
				sibling.Enabled = false
				sibling = v.commit(t, sibling)
				moved := copySpec(sibling)
				moved.Listen = freeAddress(t)
				_, movedPort, _ := net.SplitHostPort(moved.Listen)
				moved.HTTPHost = net.JoinHostPort("other.business.test", movedPort)
				v.commit(t, moved)
				// Keep the original authority for this actual post-removal request. TLS
				// remains explicitly approved, but the removed HTTP owner must be absent.
				fetchOther(421)
			}
			v.rejected(t, action, form, false, 410)
			res, body := v.call(t, "GET", link, nil)
			visitorTLSStatus(t, res, body, 410, "return-unavailable")
			if len(v.upstream.all()) != 0 {
				t.Fatal("stale original target reached primary upstream")
			}
			observations := otherRequests.all()
			if len(observations) != 1 || observations[0].Method != "GET" || observations[0].Path != "/live-owner" {
				t.Fatal("other Host dispatched beyond its explicit live probe", observations)
			}
			independent()
			t.Logf("actual active Host %s: typed TLS approval of business.test + other.business.test; exact other.business.test SNI/Host GET 200; old business.test ri POST/GET 410; old-target dispatch=0; independent HTTPS remains 200", mode)
		})
	}
}
