package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cloudflaredPreparedStateFixture(t *testing.T) (*Gateway, Principal, Job) {
	t.Helper()
	g, p, _, draft := cloudflaredGatewayFixture(t)
	review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("b", 32))
	if e != nil {
		t.Fatal(e)
	}
	return g, p, job
}
func TestCloudflaredCodecRejectsAmbiguousPrivateAndPublicProjection(t *testing.T) {
	g, p, job := cloudflaredPreparedStateFixture(t)
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = json.Marshal(public); e != nil {
		t.Fatal("valid public pseudonym failed", e)
	}
	reject := func(name string, b []byte) {
		t.Helper()
		path := filepath.Join(localPrivateDir(t), name+".json")
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := load(path); e == nil {
			t.Fatal(name, "malformed private state accepted")
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(b) {
			t.Fatal(name, "recovery rewrote evidence")
		}
	}
	for name, malformed := range map[string][]byte{
		"schema-floor":        []byte(strings.Replace(string(raw), `"schema":28`, `"schema":27`, 1)),
		"case-field":          []byte(strings.Replace(string(raw), `"cloudflared":`, `"Cloudflared":`, 1)),
		"duplicate-operation": []byte(strings.Replace(string(raw), `"operation":"cloudflared.prepare"`, `"operation":"cloudflared.prepare","operation":""`, 1)),
		"case-operation":      []byte(strings.Replace(string(raw), `"operation":"cloudflared.prepare"`, `"Operation":"cloudflared.prepare"`, 1)),
		"pseudo-owner":        []byte(strings.Replace(string(raw), `"ownerID":"`+p.Actor+`"`, `"ownerID":"actor-`+strings.Repeat("a", 24)+`"`, 1)),
		"pseudo-disk-job":     []byte(strings.Replace(string(raw), `"actor":"`+p.Actor+`","digest":"`+job.Digest, `"actor":"actor-`+strings.Repeat("a", 24)+`","digest":"`+job.Digest, 1)),
		"null-code":           []byte(strings.Replace(string(raw), `"operation":"cloudflared.prepare"`, `"operation":"cloudflared.prepare","code":null`, 1)),
		"unknown-definition":  []byte(strings.Replace(string(raw), `"tunnelID":"`+cloudflaredSyntheticTunnel+`"`, `"tunnelID":"`+cloudflaredSyntheticTunnel+`","nativePath":"/tmp/unapproved"`, 1)),
	} {
		if string(malformed) == string(raw) {
			t.Fatal(name, "fixture mutation did not target actual codec")
		}
		reject(name, malformed)
	}
}
func TestCloudflaredCodecRejectsDuplicateHistoricalPlanIDs(t *testing.T) {
	g, p, _ := cloudflaredPreparedStateFixture(t)
	draft := CloudflaredDraft{Name: "prepared-tunnel", Version: g.state.Version, SourceService: "owned-http", TunnelID: cloudflaredSyntheticTunnel, Hostname: "owned-fixture.example"}
	review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("c", 32)); e != nil {
		t.Fatal(e)
	}
	state := clone(g.state)
	for _, j := range state.Jobs {
		if j.Operation == cloudflaredPrepareOperation && j.PlanID != review.ID {
			j.ID = NewID()
			state.Jobs = append(state.Jobs, j)
			state.Keys[p.Actor+":k-"+strings.Repeat("d", 32)] = j.ID
			break
		}
	}
	raw, e := json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	var restored diskState
	if e = json.Unmarshal(raw, &restored); e == nil {
		t.Fatal("duplicate historical plan ID accepted")
	}
}

func TestCloudflaredRecoveryInspectionRecognizesExactSchema28WithoutAuthority(t *testing.T) {
	g, _, _ := cloudflaredPreparedStateFixture(t)
	path := g.path
	g.Close()
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	candidate := filepath.Join(localPrivateDir(t), "candidate.json")
	if e = os.WriteFile(candidate, raw, 0600); e != nil {
		t.Fatal(e)
	}
	report, e := InspectLocalRecovery(filepath.Dir(path), candidate)
	if e != nil || report.Source.Format != "enrolled" || report.Candidate.Format != "enrolled" || report.Source.Schema != 28 || report.GrantIssued || report.ApplyAvailable {
		t.Fatal("schema28 inspection is not read-only enrolled", report, e)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatal("inspection changed prepared source")
	}
}

func TestCloudflaredExactSchemaUnionPreservesTerminalAndUnknown(t *testing.T) {
	for _, n := range []int{28, 31, 32, 33, mcpGrantAuditSchema, cloudflareDNSSchema, autoDNSSchema} {
		if !supportedStateSchema(n) {
			t.Fatal("installed schema rejected", n)
		}
	}
	for _, n := range []int{0, 13, 14, 15, 29, 30, 37, 999} {
		s := diskState{Schema: n, Cloudflared: &cloudflaredDisk{}}
		raiseStateFeatureSchema(&s)
		if s.Schema != n || supportedStateSchema(n) {
			t.Fatal("unknown schema promoted/admitted", n, s.Schema)
		}
	}
	s := diskState{Schema: 31, Cloudflared: &cloudflaredDisk{}}
	raiseStateFeatureSchema(&s)
	if s.Schema != 31 {
		t.Fatal("terminal schema downgraded")
	}
}
