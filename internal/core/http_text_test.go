package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func textSpecFixture() Spec {
	return Spec{Kind: "http", Name: "text", Listen: "127.0.0.1:18080", HTTPAction: "text", HTTPText: &HTTPTextResponse{Version: "constant-v1", Status: 200, Body: ""}}
}

func textGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g := openTest(t)
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "text-fixture-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p
}

func TestHTTPTextPolicy(t *testing.T) {
	if httpAction(Spec{Kind: "http"}) != "proxy" || isHTTPText(Spec{Kind: "http"}) {
		t.Fatal("legacy default changed")
	}
	for _, status := range []int{200, 400, 403, 404, 410, 429, 500, 502, 503, 504} {
		s := textSpecFixture()
		s.HTTPText.Status = status
		if !isHTTPText(s) || validate(s) != nil {
			t.Fatalf("status %d rejected", status)
		}
	}
	for _, status := range []int{0, 199, 201, 204, 205, 301, 304, 401, 407, 600} {
		s := textSpecFixture()
		s.HTTPText.Status = status
		code(t, validate(s), "http_text_policy_invalid")
	}
	for _, body := range []string{"", strings.Repeat("a", 8192), strings.Repeat("中", 2730) + "ab", "\t\n", "🙂e\u0301👩\u200d💻", "${value} {PATH} {{literal}} %s <script>literal</script>\n"} {
		s := textSpecFixture()
		s.HTTPText.Body = body
		if e := validate(s); e != nil {
			t.Fatal("valid body rejected", e)
		}
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		var out Spec
		if e = json.Unmarshal(raw, &out); e != nil || out.HTTPText.Body != body {
			t.Fatal("body changed", e)
		}
	}
	bad := []string{strings.Repeat("a", 8193), strings.Repeat("中", 2730) + "abc", string([]byte{0xff}), "\rbody", "body\r", "bo\rdy", "body\r\n"}
	for r := rune(0); r <= 0x9f; r++ {
		if (r < 0x20 || r >= 0x7f) && r != '\t' && r != '\n' {
			bad = append(bad, string(r))
		}
	}
	for _, r := range []rune{0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069} {
		bad = append(bad, string(r))
	}
	for i, body := range bad {
		t.Run(fmt.Sprint("invalid-body-", i), func(t *testing.T) {
			s := textSpecFixture()
			s.HTTPText.Body = body
			code(t, validate(s), "http_text_policy_invalid")
		})
	}
	for _, edit := range []func(*Spec){
		func(s *Spec) { s.HTTPText = nil }, func(s *Spec) { s.HTTPText.Version = "constant-v2" }, func(s *Spec) { s.Target = "127.0.0.1:19090" },
		func(s *Spec) { s.HTTPAction = "" }, func(s *Spec) { s.HTTPAction = "proxy" }, func(s *Spec) { s.HTTPAction = "redirect" },
		func(s *Spec) { s.UpstreamScheme = "http" }, func(s *Spec) { s.TLSRootPEM = "hidden" }, func(s *Spec) { s.TLSServerName = "hidden" },
		func(s *Spec) { s.BackendDNS = &BackendDNSPolicy{} }, func(s *Spec) { s.BackendPool = &BackendPoolPolicy{} }, func(s *Spec) { s.HTTPTransfer = transferPolicyFixture() },
		func(s *Spec) { s.HTTPCORS = &HTTPCORSPolicy{} }, func(s *Spec) { s.HTTPStripPrefix = true }, func(s *Spec) { s.HTTPPreserveHost = true }, func(s *Spec) { s.HTTPForwardHeaders = "append" },
		func(s *Spec) { s.WebSocket = true }, func(s *Spec) { s.WebSocketMaxSeconds = 1 }, func(s *Spec) { s.HTTPRedirectURL = "hidden" }, func(s *Spec) { s.HTTPRedirectStatus = 301 }, func(s *Spec) { s.HTTPRedirectQuery = "drop" },
		func(s *Spec) { s.Site = "hidden" }, func(s *Spec) { s.SiteDigest = "hidden" }, func(s *Spec) { s.StaticPolicy = &StaticSitePolicy{} },
	} {
		s := textSpecFixture()
		edit(&s)
		code(t, validate(s), "http_text_policy_invalid")
	}
	for _, kind := range []string{"", "tcp", "udp", "static", "wol", "stun", "ddns", "certificate", "ipdb"} {
		s := textSpecFixture()
		s.Kind = kind
		code(t, validate(s), "http_text_policy_invalid")
	}
}

func TestHTTPTextExactJSON(t *testing.T) {
	valid := `{"version":"constant-v1","status":200,"body":""}`
	invalid := []string{`null`, `[]`, `1`, `{}`, `{"status":200,"body":""}`, `{"version":"constant-v1","body":""}`, `{"version":"constant-v1","status":200}`, `{"version":"constant-v1","status":200,"body":"\ud800"}`, `{"version":"constant-v1","status":200,"body":"\udc00"}`, string(append([]byte(`{"version":"constant-v1","status":200,"body":"`), 0xff, '"', '}'))}
	for _, key := range []string{"version", "status", "body"} {
		var fields map[string]json.RawMessage
		if e := json.Unmarshal([]byte(valid), &fields); e != nil {
			t.Fatal(e)
		}
		marker := `"` + key + `":` + string(fields[key])
		invalid = append(invalid, strings.Replace(valid, marker, marker+","+marker, 1), strings.Replace(valid, `"`+key+`"`, `"`+strings.ToUpper(key[:1])+key[1:]+`"`, 1), strings.Replace(valid, marker, `"`+key+`":null`, 1))
	}
	invalid = append(invalid, strings.Replace(valid, "}", `,"unknown":1}`, 1), strings.Replace(valid, "200", `"200"`, 1), strings.Replace(valid, "200", "2e2", 1), strings.Replace(valid, `"constant-v1"`, `"wrong"`, 1), strings.Replace(valid, `"body":""`, `"body":12`, 1))
	for i, policy := range invalid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p := HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "previous"}
			code(t, json.Unmarshal([]byte(policy), &p), "http_text_policy_invalid")
			var s Spec
			code(t, json.Unmarshal([]byte(`{"kind":"http","httpAction":"text","httpText":`+policy+`}`), &s), "http_text_policy_invalid")
		})
	}
	for _, raw := range []string{`{"httpText":null}`, `{"kind":"http","httpAction":"text"}`, `{"httpText":` + valid + `}`, `{"kind":"tcp","httpText":` + valid + `}`} {
		var s Spec
		code(t, json.Unmarshal([]byte(raw), &s), "http_text_policy_invalid")
	}
	for _, raw := range []string{`{}`, `{"httpAuth":null,"staticPolicy":null,"httpTransfer":null}`} {
		var s Spec
		if e := json.Unmarshal([]byte(raw), &s); e != nil {
			t.Fatal("legacy optional null changed", e)
		}
	}
	var s Spec
	if e := json.Unmarshal([]byte(`{"kind":"http","httpAction":"text","httpText":`+valid+`}`), &s); e != nil || s.HTTPText.Body != "" {
		t.Fatal("explicit empty body rejected", e)
	}
	var paired HTTPTextResponse
	if e := json.Unmarshal([]byte(`{"version":"constant-v1","status":200,"body":"\ud83d\ude42"}`), &paired); e != nil || paired.Body != "🙂" {
		t.Fatal("valid surrogate pair rejected", e)
	}
}

func TestHTTPTextCopyAndDigest(t *testing.T) {
	if copyHTTPText(nil) != nil || !httpTextEqual(nil, nil) {
		t.Fatal("nil changed")
	}
	s := textSpecFixture()
	s.HTTPText.Body = "line one\n\tline two\n"
	copied := copySpec(s)
	original := digest(copied)
	s.HTTPText.Body = "changed"
	if copied.HTTPText.Body == s.HTTPText.Body {
		t.Fatal("copy aliases input")
	}
	for _, edit := range []func(*HTTPTextResponse){func(p *HTTPTextResponse) { p.Version = "constant-v2" }, func(p *HTTPTextResponse) { p.Status = 503 }, func(p *HTTPTextResponse) { p.Body += "!" }} {
		changed := copySpec(copied)
		edit(changed.HTTPText)
		if digest(changed) == original || httpTextEqual(changed.HTTPText, copied.HTTPText) || httpRequestPolicyEqual(changed, copied) {
			t.Fatal("policy absent from approval or stop-first")
		}
	}
	if httpTextEqual(nil, copied.HTTPText) || !httpTextEqual(copyHTTPText(copied.HTTPText), copied.HTTPText) {
		t.Fatal("equality changed")
	}
	g, p := textGateway(t)
	plan, e := g.Preview(p, copied)
	if e != nil {
		t.Fatal(e)
	}
	copied.HTTPText.Body = "input mutation"
	plan.After.HTTPText.Body = "returned plan mutation"
	stored := g.plans[plan.ID]
	if stored.Digest != original || digest(stored.After) != original {
		t.Fatal("approved plan aliases caller")
	}
	if j, e := g.Execute(p, plan.ID, "text-copies-create"); e != nil || j.Status != "succeeded" {
		t.Fatal("disabled text save", e)
	}
	if digest(g.state.Services[0]) != original {
		t.Fatal("execute lost literal body")
	}
	loaded, e := load(g.path)
	if e != nil || loaded.Services[0].HTTPText.Body != stored.After.HTTPText.Body {
		t.Fatal("load changed LF body", e)
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	var decoded diskState
	if e = json.Unmarshal(raw, &decoded); e != nil || decoded.Services[0].HTTPText.Body != stored.After.HTTPText.Body {
		t.Fatal("disk round trip", e)
	}
}

func TestHTTPTextTargetlessNetwork(t *testing.T) {
	s := textSpecFixture()
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
	if len(backendEdges(s)) != 0 {
		t.Fatal("text created backend graph edge")
	}
	invalid := copySpec(s)
	invalid.Target = "127.0.0.1:19090"
	if len(backendEdges(invalid)) == 0 {
		t.Fatal("invalid text bypassed backend graph")
	}
	s.Listen = "192.168.40.1:18080"
	s.Network = &NetworkPolicy{Mode: "private-v1", SourceCIDRs: []string{"192.168.40.0/24"}}
	if e := validate(s); e != nil {
		t.Fatal("private targetless text", e)
	}
	if e := validateManagementPort(s, 19090); e != nil {
		t.Fatal(e)
	}
	code(t, validateManagementPort(s, 18080), "network_management_port_reserved")
	for _, field := range []string{"target", "targetCIDR", "targetIPv6CIDR"} {
		bad := copySpec(s)
		switch field {
		case "target":
			bad.Target = "192.168.40.2:19090"
		case "targetCIDR":
			bad.Network.TargetCIDR = "192.168.40.0/24"
		case "targetIPv6CIDR":
			bad.Network.TargetIPv6CIDR = "fc00::/7"
		}
		if validate(bad) == nil {
			t.Fatal("target authority accepted", field)
		}
	}
	s.Network.SourceCIDRs = []string{"0.0.0.0/0"}
	code(t, validate(s), "network_invalid")
	s = textSpecFixture()
	s.Name = "../bad"
	code(t, validate(s), "invalid_spec")
	s = textSpecFixture()
	s.Listen = "0.0.0.0:18080"
	code(t, validate(s), "invalid_spec")
	if canonicalStopSpec(textSpecFixture()).UpstreamScheme != "" {
		t.Fatal("stop synthesized upstream")
	}
}

func TestHTTPTextNoBackendPreflight(t *testing.T) {
	g, p := textGateway(t)
	s := textSpecFixture()
	s.Enabled = true
	// A successful enabled preview with no target proves the old target probe is not reached.
	if _, e := g.Preview(p, s); e != nil {
		t.Fatal("targetless preview probed backend", e)
	}
	for _, edit := range []func(*Spec){func(s *Spec) { s.BackendDNS = &BackendDNSPolicy{} }, func(s *Spec) {
		s.BackendPool = &BackendPoolPolicy{Targets: []BackendTarget{{Target: "hidden.invalid:80"}}}
	}} {
		bad := textSpecFixture()
		edit(&bad)
		_, e := g.Preview(p, bad)
		code(t, e, "http_text_policy_invalid")
	}
	if len(g.backendDNSPreflights) != 0 {
		t.Fatal("text started backend preflight")
	}
}

func TestHTTPTextEnrollmentAdmission(t *testing.T) {
	g := openTest(t)
	if e := g.CheckPrincipal(owner); e != nil || g.state.Schema != 2 || g.state.Identity != nil {
		t.Fatal("not authorized bootstrap fixture", e)
	}
	before, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	initialPlans := len(g.plans)
	dir := filepath.Dir(g.path)
	files, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"disabled", "enabled", "copy", "restore", "auth-enabled"} {
		s := textSpecFixture()
		s.Enabled = mode == "enabled" || mode == "auth-enabled"
		if mode == "copy" {
			s.Name = "copied"
		}
		if mode == "auth-enabled" {
			s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
		}
		var e error
		if mode == "restore" {
			_, e = g.previewWithRestore(owner, s, nil, &objectRestoreApproval{BaseVersion: g.state.Version, SnapshotVersion: 0, Operation: "config.restore"})
		} else {
			_, e = g.Preview(owner, s)
		}
		code(t, e, "identity_uninitialized")
	}
	// New Execute admission may not trust an internally injected bootstrap Plan.
	s := textSpecFixture()
	plan := Plan{ID: "text-injected", Actor: owner.Actor, Session: owner.Session, After: s, Digest: digest(s), Version: g.state.Version, Expires: time.Now().Add(time.Minute)}
	g.plans[plan.ID] = plan
	_, e = g.Execute(owner, plan.ID, "text-injected-key")
	code(t, e, "identity_uninitialized")
	delete(g.plans, plan.ID)
	after, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	nowFiles, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(before, after) || len(g.plans) != initialPlans || len(files) != len(nowFiles) || len(g.forwards) != 0 || len(g.httpListeners) != 0 {
		t.Fatal("rejected text changed state, artifacts, plans or listeners")
	}
	if _, e = os.Lstat(g.path + ".identity-required"); !os.IsNotExist(e) {
		t.Fatal("rejection created identity marker", e)
	}
	ordinary := Spec{Kind: "http", Name: "ordinary", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090"}
	if _, e = g.Preview(owner, ordinary); e != nil {
		t.Fatal("ordinary bootstrap HTTP changed", e)
	}
	enrolled, p := textGateway(t)
	if _, e = enrolled.Preview(p, textSpecFixture()); e != nil {
		t.Fatal("enrolled owner rejected", e)
	}
}

func TestHTTPTextResponseHeaderPolicy(t *testing.T) {
	for _, action := range []string{"proxy", "text"} {
		s := textSpecFixture()
		s.HTTPAction = action
		if action == "proxy" {
			s.HTTPText = nil
			s.Target = "127.0.0.1:19090"
		}
		s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Status", Value: "ready"}, {Name: "X-Content-Type-Options", Value: "nosniff"}, {Name: "Referrer-Policy", Value: "no-referrer"}}
		if e := validate(s); e != nil {
			t.Fatal("safe headers rejected", action, e)
		}
		for _, row := range []HTTPResponseHeader{{"Content-Type", "text/html"}, {"Content-Length", "1"}, {"Cache-Control", "public"}, {"Set-Cookie", "hidden=1"}, {"Access-Control-Allow-Origin", "*"}, {"X-Happy-Session", "hidden"}, {"X-Content-Type-Options", ""}, {"X-Content-Type-Options", "sniff"}, {"X-Large", strings.Repeat("x", 1025)}} {
			s.HTTPResponseHeaders = []HTTPResponseHeader{row}
			code(t, validate(s), "invalid_response_header_policy")
		}
		s.HTTPResponseHeaders = nil
		for i := 0; i < 9; i++ {
			s.HTTPResponseHeaders = append(s.HTTPResponseHeaders, HTTPResponseHeader{Name: fmt.Sprintf("X-Row-%d", i), Value: "v"})
		}
		code(t, validate(s), "invalid_response_header_policy")
		s.HTTPResponseHeaders = []HTTPResponseHeader{{"X-One", strings.Repeat("a", 1024)}, {"X-Two", strings.Repeat("b", 1024)}, {"X-Three", strings.Repeat("c", 1024)}, {"X-Four", strings.Repeat("d", 1024)}}
		code(t, validate(s), "invalid_response_header_policy")
	}
	for _, kind := range []string{"static", "tcp"} {
		s := Spec{Kind: kind, HTTPResponseHeaders: []HTTPResponseHeader{{"X-Status", "ready"}}}
		code(t, validateResponseHeaders(s), "invalid_response_header_policy")
	}
	s := Spec{Kind: "http", HTTPAction: "redirect", HTTPResponseHeaders: []HTTPResponseHeader{{"X-Status", "ready"}}}
	code(t, validateResponseHeaders(s), "invalid_response_header_policy")
}
