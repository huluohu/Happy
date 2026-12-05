package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWebDAVPrivateStateRejectsAmbiguousRegistry(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("d", 32)); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	guardRaw, _ := json.Marshal(g.state.WebDAVResources[plan.ResourceID])
	entry := `"` + plan.ResourceID + `":` + string(guardRaw)
	cases := map[string]string{
		"case":               strings.Replace(string(raw), `"ownerID":`, `"OwnerID":`, 1),
		"duplicate":          strings.Replace(string(raw), `"ownerID":`, `"schema":1,"ownerID":`, 1),
		"duplicate-registry": strings.Replace(string(raw), entry, entry+","+entry, 1),
		"duplicate-binding":  strings.Replace(string(raw), `"retired":false`, `"retired":false,"retired":false`, 1),
		"unknown":            strings.Replace(string(raw), `"ownerID":`, `"Unknown":0,"ownerID":`, 1),
		"trailing":           string(raw) + `{}`,
		"null-binding":       strings.Replace(string(raw), `"subjects":[`, `"subjects":null,"notSubjects":[`, 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			var state diskState
			if json.Unmarshal([]byte(input), &state) == nil {
				t.Fatal("ambiguous registry accepted")
			}
		})
	}
}
func TestWebDAVSpecRequiresStrictBusinessTLSResourcePolicy(t *testing.T) {
	valid := Spec{Kind: "webdav", Name: "private-dav", Listen: "127.0.0.1:18080", HTTPHost: "business.test:18080", HTTPPathPrefix: "/dav", FrontendProtocol: "https", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}, WebDAV: &WebDAVPolicy{Version: "private-dav-v1", ResourceID: "dav-" + strings.Repeat("a", 32), MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 30}}
	if e := validate(valid); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*Spec){"anonymous": func(s *Spec) { s.HTTPAuth = nil }, "session": func(s *Spec) { s.HTTPAuth.Mode = "session" }, "exemption": func(s *Spec) { s.HTTPAuth.ExcludedPaths = []string{"/public"} }, "plaintext": func(s *Spec) { s.FrontendProtocol = "" }, "target": func(s *Spec) { s.Target = "127.0.0.1:12345" }, "root": func(s *Spec) { s.HTTPPathPrefix = "/" }, "strip": func(s *Spec) { s.HTTPStripPrefix = true }, "hostpath": func(s *Spec) { s.WebDAV.ResourceID = "/tmp/arbitrary-root" }, "headers": func(s *Spec) { s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Test", Value: "x"}} }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := copySpec(valid)
			mutate(&s)
			if validate(s) == nil {
				t.Fatal("unsafe WebDAV spec accepted")
			}
		})
	}
	b, _ := json.Marshal(valid)
	var decoded Spec
	if e := json.Unmarshal(b, &decoded); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal([]byte(strings.Replace(string(b), `"webdav":`, `"WebDAV":`, 1)), &decoded); e == nil {
		t.Fatal("case-aliased policy accepted")
	}
}
