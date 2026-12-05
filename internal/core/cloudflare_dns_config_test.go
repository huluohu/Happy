package core

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func cloudflareConfigSpec() Spec {
	return Spec{Kind: "ddns", Name: "cloud-home", Enabled: true, CloudflareDNS: &CloudflareDNSConfig{Provider: "cloudflare-v1", CredentialRef: "home-dns", ZoneID: strings.Repeat("a", 32), RecordID: strings.Repeat("b", 32), RecordName: "home.example", RecordType: "A", Content: "192.0.2.2"}}
}
func TestCloudflareDNSConfigCanonicalAndAtomicDecode(t *testing.T) {
	s := cloudflareConfigSpec()
	if e := validate(s); e != nil {
		t.Fatal("valid passive config", e)
	}
	copy := copySpec(s)
	copy.CloudflareDNS.Content = "192.0.2.9"
	if s.CloudflareDNS.Content != "192.0.2.2" || digest(copy) == digest(s) {
		t.Fatal("aliased config or unbound digest")
	}
	raw, _ := json.Marshal(s)
	for _, bad := range []string{`{"kind":"ddns","name":"cloud-home","cloudflareDNS":null}`, strings.Replace(string(raw), `"kind":"ddns"`, `"kind":"tcp"`, 1)} {
		var out Spec
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("null/cross-kind typed field accepted")
		}
	}
	for _, bad := range []string{strings.Replace(string(raw), `"cloudflare-v1"`, `null`, 1), strings.Replace(string(raw), `"cloudflare-v1"`, `"fixture-v1"`, 1), strings.Replace(string(raw), `"home.example"`, `"Home.example"`, 1), strings.Replace(string(raw), `"home.example"`, `"xn--0.example"`, 1), strings.Replace(string(raw), `"192.0.2.2"`, `"0.0.0.0"`, 1), strings.Replace(string(raw), `"192.0.2.2"`, `"224.0.0.1"`, 1), strings.Replace(string(raw), `"content":"192.0.2.2"`, `"content":"192.0.2.2","token":"synthetic-secret"`, 1), strings.Replace(string(raw), `"recordType":"A"`, `"recordType":"A","recordType":"AAAA"`, 1), strings.Replace(string(raw), `"cloudflareDNS":{`, `"cloudflareDNS":null,"ignored":{`, 1)} {
		var got Spec
		if json.Unmarshal([]byte(bad), &got) == nil {
			t.Error("malformed typed config decoded")
		}
	}
	var previous = copySpec(s)
	fixture := fixtureSpec("127.0.0.1:18889")
	b, _ := json.Marshal(fixture)
	if e := json.Unmarshal(b, &previous); e != nil || previous.CloudflareDNS != nil || validate(previous) != nil {
		t.Fatal("typed decode retained previous foreign state", e)
	}
	both := copySpec(s)
	both.DDNS = fixture.DDNS
	if validate(both) == nil {
		t.Fatal("mixed provider config")
	}
	duplicate := copySpec(s)
	duplicate.Name = "alias"
	if validateServices([]Spec{s, duplicate}) == nil {
		t.Fatal("duplicate remote tuple")
	}
}
func TestCloudflareDNSConfigIssuedOwnerPersistence(t *testing.T) {
	g, p := profileGateway(t)
	s := cloudflareConfigSpec()
	if _, e := g.Preview(p, s); e == nil {
		t.Fatal("password-only authority configured real provider")
	}
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []Principal{owner, {Role: "owner", Actor: p.Actor, Session: p.Session}, func() Principal { x := p; x.Scoped = true; x.ServiceNames = map[string]bool{s.Name: true}; return x }()} {
		if _, e := g.Preview(bad, s); e == nil {
			t.Fatal("forged/scoped/legacy principal accepted")
		}
	}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal("issued preview", e)
	}
	plan.After.CloudflareDNS.Content = "192.0.2.100"
	q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cloud-other")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(q); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(q, plan.ID, "cloud-wrong-session"); e == nil {
		t.Fatal("cross-session execution")
	}
	job, e := g.Execute(p, plan.ID, "cloud-config")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	snap, e := g.Snapshot(p)
	if e != nil || snap.Schema != 35 || len(snap.Services) != 1 || snap.Services[0].CloudflareDNS.Content != "192.0.2.2" || len(g.forwards) != 0 || snap.Runtime[s.Name] != "ddns_cloudflare_locked" {
		t.Fatal("passive config mismatch", e, snap.Schema, snap.Runtime)
	}
	// Removing the typed field or restoring a fixture still modifies the protected before-version.
	unissued, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cloud-unissued-after")
	if e != nil {
		t.Fatal(e)
	}
	replacement := fixtureSpec("127.0.0.1:18889")
	replacement.Name = s.Name
	if _, e = g.Preview(unissued, replacement); e == nil {
		t.Fatal("before-version owner bypass")
	}
	if _, e = g.Execute(unissued, plan.ID, "cloud-config"); e == nil {
		t.Fatal("generic key replay bypassed formal owner")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen", e)
	}
	defer reopened.Close()
	if reopened.runtime[s.Name] != "ddns_cloudflare_locked" || len(reopened.forwards) != 0 {
		t.Fatal("restart activated provider")
	}
	data, e := os.ReadFile(path)
	if e != nil || strings.Contains(string(data), "synthetic persistent identity fixture") {
		t.Fatal("unexpected secret")
	}
}
func TestCloudflareDNSFeatureSchemaHistory(t *testing.T) {
	s := diskState{State: State{Schema: 34, Services: []Spec{cloudflareConfigSpec()}}}
	if validateStateFeatureSchema(s) == nil {
		t.Fatal("feature accepted below schema35")
	}
	raiseStateFeatureSchema(&s)
	if s.Schema != 35 || validateStateFeatureSchema(s) != nil {
		t.Fatal("feature floor")
	}
	h := diskState{State: State{Schema: 34, Snapshots: []ConfigSnapshot{{Version: 0, Services: s.Services}}}}
	raiseStateFeatureSchema(&h)
	if h.Schema != 35 {
		t.Fatal("history feature lost")
	}
	old := diskState{State: State{Schema: 2, Services: []Spec{fixtureSpec("127.0.0.1:18889")}}}
	raiseStateFeatureSchema(&old)
	if old.Schema != 2 {
		t.Fatal("old fixture promoted")
	}
	for _, v := range []int{13, 14, 15, 999} {
		bad := s
		bad.Schema = v
		raiseStateFeatureSchema(&bad)
		if bad.Schema != v || supportedStateSchema(v) {
			t.Fatal("unsupported schema reinterpreted")
		}
	}
}

func TestCloudflareDNSBootstrapAndRecoveryDenied(t *testing.T) {
	bootstrap := openTest(t)
	if _, e := bootstrap.Preview(owner, cloudflareConfigSpec()); e == nil {
		t.Fatal("bootstrap configured Cloudflare")
	}
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.state.WriteBlocked = true
	g.mu.Unlock()
	if g.AuthenticationMode() != "recovery" {
		t.Fatal("fixture did not enter recovery")
	}
	if _, e := g.Preview(p, cloudflareConfigSpec()); e == nil {
		t.Fatal("recovery configured Cloudflare")
	}
}

func TestCloudflareDNSFeatureCoexistsWithMCPGrant(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	plan, e := g.Preview(p, cloudflareConfigSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "cloud-mixed-config"); e != nil {
		t.Fatal(e)
	}
	audience := "http://127.0.0.1:16666/api/mcp/read"
	grant, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, audience)
	if e != nil {
		t.Fatal("MCP preview on35", e)
	}
	out, e := g.ExecuteMCPGrant(p, grant.ID, "cloud-mixed-grant", audience)
	if e != nil {
		t.Fatal("MCP execute on35", e)
	}
	if g.state.Schema != 35 || out.Secret.Take() == "" {
		t.Fatal("schema downgrade or missing one-shot grant")
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	var round diskState
	if e = json.Unmarshal(raw, &round); e != nil {
		t.Fatal("schema35 mixed strict state", e)
	}
	if round.Schema != 35 || validateStateFeatureSchema(round) != nil {
		t.Fatal("mixed state lost feature qualification")
	}
	var below diskState
	if json.Unmarshal([]byte(strings.Replace(string(raw), `"schema":35`, `"schema":34`, 1)), &below) == nil {
		t.Fatal("actual mixed state read at oldfeature floor")
	}

}
