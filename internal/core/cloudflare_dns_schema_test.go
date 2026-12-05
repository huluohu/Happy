package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCloudflareDNSJobMetadataCannotDisappear(t *testing.T) {
	// Even without a live service, the operation tag must never downgrade to an
	// ordinary generic job whose target fence has disappeared.
	raw := `{"operation":"ddns.cloudflare_update","service":"cloud-home","planId":"` + strings.Repeat("a", 48) + `","id":"` + strings.Repeat("b", 48) + `","actor":"owner","digest":"` + strings.Repeat("c", 64) + `","status":"unknown","code":"interrupted","version":1,"at":"2026-11-18T00:00:00Z"}`
	for _, tail := range []string{"", `,"cloudflareDNS":null`, `,"cloudflareDNS":{}`, `,"CloudflareDNS":{}`, `,"cloudflareDNS":{"token":"synthetic-secret"}`} {
		candidate := strings.TrimSuffix(raw, "}") + tail + "}"
		var j Job
		if json.Unmarshal([]byte(candidate), &j) == nil {
			t.Errorf("accepted incomplete cloudflare job variant %d", len(tail))
		}
	}
}
func TestCloudflareDNSAuditMetadataCannotDisappear(t *testing.T) {
	raw := `{"jobId":"` + strings.Repeat("b", 48) + `","actor":"owner","action":"ddns.cloudflare_update","digest":"` + strings.Repeat("c", 64) + `","status":"running","at":"2026-11-18T00:00:00Z","service":"cloud-home"}`
	for _, tail := range []string{"", `,"cloudflareDNS":null`, `,"cloudflareDNS":{}`} {
		var a Audit
		if json.Unmarshal([]byte(strings.TrimSuffix(raw, "}")+tail+"}"), &a) == nil {
			t.Errorf("accepted incomplete cloudflare audit variant %d", len(tail))
		}
	}
}

func TestCloudflareDNSJobMetadataRoundTrip(t *testing.T) {
	metadata := map[string]any{"provider": "cloudflare-v1", "credentialRef": "home-dns", "zoneId": strings.Repeat("a", 32), "recordId": strings.Repeat("b", 32), "recordName": "home.example", "recordType": "A", "before": "192.0.2.1", "after": "192.0.2.2", "configDigest": strings.Repeat("d", 64)}
	// The deterministic intent codec will be asserted against a stable canonical
	// value in the implementation phase; this roundtrip cannot silently discard it.
	rawMap := map[string]any{"operation": "ddns.cloudflare_update", "service": "cloud-home", "planId": strings.Repeat("a", 48), "id": strings.Repeat("b", 48), "actor": "owner", "digest": strings.Repeat("c", 64), "status": "running", "version": float64(1), "at": "2026-11-18T00:00:00Z", "cloudflareDNS": metadata}
	raw, _ := json.Marshal(rawMap)
	var j Job
	if e := json.Unmarshal(raw, &j); e != nil {
		t.Fatal("well-shaped metadata", e)
	}
	output, _ := json.Marshal(j)
	var got map[string]any
	if json.Unmarshal(output, &got) != nil {
		t.Fatal("invalid output")
	}
	if !reflect.DeepEqual(got["cloudflareDNS"], metadata) {
		t.Fatal("typed target evidence discarded")
	}
}

func cloudflareEvidenceFixture() diskState {
	m := &CloudflareDNSIntent{Provider: "cloudflare-v1", CredentialRef: "home-dns", ZoneID: strings.Repeat("a", 32), RecordID: strings.Repeat("b", 32), RecordName: "home.example", RecordType: "A", Before: "192.0.2.1", After: "192.0.2.2", ConfigDigest: digest(cloudflareConfigSpec())}
	at := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	raw, _ := json.Marshal(struct {
		Operation string               `json:"operation"`
		Service   string               `json:"service"`
		Version   uint64               `json:"version"`
		Intent    *CloudflareDNSIntent `json:"intent"`
	}{cloudflareDNSUpdateOperation, "cloud-home", 1, m})
	sum := sha256.Sum256(append([]byte("happy.cloudflare.intent.v1\x00"), raw...))
	j := Job{Operation: cloudflareDNSUpdateOperation, Service: "cloud-home", PlanID: strings.Repeat("a", 48), ID: strings.Repeat("b", 48), Actor: "owner", Digest: hex.EncodeToString(sum[:]), Status: "running", Version: 1, At: at, CloudflareDNS: m}
	a := Audit{JobID: j.ID, Actor: j.Actor, Action: j.Operation, Digest: j.Digest, Status: j.Status, At: at, Service: j.Service, CloudflareDNS: copyCloudflareDNSIntent(m)}
	return diskState{State: State{Schema: 35, Version: 1, Jobs: []Job{j}, Audit: []Audit{a}}, Keys: map[string]string{"owner:review-key": j.ID}}
}
func TestCloudflareDNSEvidenceStateRelationships(t *testing.T) {
	s := cloudflareEvidenceFixture()
	if e := validateStateFeatureSchema(s); e != nil {
		t.Fatal("valid running evidence", e)
	}
	cases := map[string]func(*diskState){
		"config-digest-forgery": func(s *diskState) {
			s.Jobs[0].CloudflareDNS.ConfigDigest = strings.Repeat("f", 64)
			s.Jobs[0].Digest = cloudflareDNSIntentDigest(s.Jobs[0].Service, s.Jobs[0].Version, s.Jobs[0].CloudflareDNS)
			s.Audit[0].CloudflareDNS = copyCloudflareDNSIntent(s.Jobs[0].CloudflareDNS)
			s.Audit[0].Digest = s.Jobs[0].Digest
		},
		"missing-audit":          func(s *diskState) { s.Audit = nil },
		"orphan-audit":           func(s *diskState) { s.Jobs = nil },
		"duplicate-job":          func(s *diskState) { s.Jobs = append(s.Jobs, s.Jobs[0]) },
		"duplicate-running":      func(s *diskState) { s.Audit = append(s.Audit, s.Audit[0]) },
		"wrong-actor":            func(s *diskState) { s.Audit[0].Actor = "another" },
		"wrong-service":          func(s *diskState) { s.Audit[0].Service = "other" },
		"wrong-digest":           func(s *diskState) { s.Jobs[0].Digest = strings.Repeat("e", 64); s.Audit[0].Digest = s.Jobs[0].Digest },
		"wrong-meta":             func(s *diskState) { s.Audit[0].CloudflareDNS.After = "192.0.2.3" },
		"missing-key":            func(s *diskState) { s.Keys = nil },
		"wrong-key":              func(s *diskState) { s.Keys = map[string]string{"other:review-key": s.Jobs[0].ID} },
		"job-only-lower-schema":  func(s *diskState) { s.Schema = 34 },
		"terminal-without-audit": func(s *diskState) { s.Jobs[0].Status = "unknown"; s.Jobs[0].Code = "interrupted" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := cloudflareEvidenceFixture()
			mutate(&v)
			if validateStateFeatureSchema(v) == nil {
				t.Fatal("accepted invalid target evidence")
			}
		})
	}
}
func TestCloudflareDNSEvidenceTerminalHistory(t *testing.T) {
	for _, status := range []string{"succeeded", "unknown"} {
		t.Run(status, func(t *testing.T) {
			s := cloudflareEvidenceFixture()
			j := &s.Jobs[0]
			j.Status = status
			action := cloudflareDNSUpdateOperation
			j.Code = "ddns_provider_response_verified"
			if status == "unknown" {
				j.Code = "interrupted"
				action = "recovery"
			}
			a := s.Audit[0]
			a.Action = action
			a.Status = status
			a.At = a.At.Add(time.Second)
			s.Audit = append(s.Audit, a)
			if e := validateStateFeatureSchema(s); e != nil {
				t.Fatal("valid terminal lifecycle", e)
			}
			s.Audit = append(s.Audit, a)
			if validateStateFeatureSchema(s) == nil {
				t.Fatal("duplicate terminal accepted")
			}
		})
	}
}

func TestCloudflareDNSEvidenceNativeRestart(t *testing.T) {
	g, _, probe := cloudflareOperationFixture(t)
	g.mu.Lock()
	s := clone(g.state)
	path := g.path
	g.mu.Unlock()
	evidence := cloudflareEvidenceFixture()
	j := evidence.Jobs[0]
	j.Version = s.Version

	j.Digest = cloudflareDNSIntentDigest(j.Service, j.Version, j.CloudflareDNS)
	a := evidence.Audit[0]
	a.Digest = j.Digest
	a.CloudflareDNS = copyCloudflareDNSIntent(j.CloudflareDNS)
	s.Jobs = append(s.Jobs, j)
	s.Audit = append(s.Audit, a)
	s.Keys[j.Actor+":review-key"] = j.ID
	if e := validateStateFeatureSchema(s); e != nil {
		t.Fatal("valid native initial fixture", e)
	}
	g.Close()
	if e := (fileStateWriter{path}).Save(s); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen running evidence", e)
	}
	defer reopened.Close()
	reopened.mu.Lock()
	raw, e := json.Marshal(reopened.state)
	reopened.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	var recovered diskState
	if e = json.Unmarshal(raw, &recovered); e != nil {
		t.Fatal("recovered evidence lost validity", e)
	}
	found := false
	for _, v := range recovered.Jobs {
		if v.ID == j.ID {
			found = true
			if v.Status != "unknown" || v.Code != "interrupted" || v.CloudflareDNS == nil {
				t.Fatal("invalid recovery")
			}
		}
	}
	if !found {
		t.Fatal("lost job")
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("restart retried provider")
	}
	if e := (fileStateWriter{path}).Save(recovered); e != nil {
		t.Fatal(e)
	}
	disk, e := load(path)
	if e != nil || len(disk.Jobs) != len(recovered.Jobs) {
		t.Fatal("recovered native save/load", e)
	}
}
func TestCloudflareDNSDuplicateOperationCannotDowngrade(t *testing.T) {
	raw := `{"operation":"ddns.cloudflare_update","operation":"ordinary","planId":"x","id":"y","actor":"owner","digest":"z","status":"unknown","version":1,"at":"2026-11-18T00:00:00Z"}`
	var j Job
	if json.Unmarshal([]byte(raw), &j) == nil {
		t.Fatal("duplicate operation hid typed evidence requirement")
	}
}

func TestCloudflareDNSMetadataContractUsesConfigDigest(t *testing.T) {
	j := cloudflareEvidenceFixture().Jobs[0]
	raw, e := json.Marshal(j)
	if e != nil {
		t.Fatal(e)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("fixture")
	}
	var meta map[string]any
	json.Unmarshal(fields["cloudflareDNS"], &meta)
	delete(meta, "configVersion")
	meta["configDigest"] = digest(cloudflareConfigSpec())
	fields["cloudflareDNS"], _ = json.Marshal(meta)
	correct, _ := json.Marshal(fields)
	var decoded Job
	if e = json.Unmarshal(correct, &decoded); e != nil {
		t.Error("contract configDigest rejected", e)
	}
	delete(meta, "configDigest")
	meta["configVersion"] = 1
	fields["cloudflareDNS"], _ = json.Marshal(meta)
	obsolete, _ := json.Marshal(fields)
	if json.Unmarshal(obsolete, &decoded) == nil {
		t.Error("unapproved version metadata accepted")
	}
}

func TestCloudflareDNSEvidencePublicDTO(t *testing.T) {
	s := cloudflareEvidenceFixture()
	out := struct {
		Job   Job     `json:"job"`
		Audit []Audit `json:"audit"`
	}{s.Jobs[0], s.Audit}
	raw, e := json.MarshalIndent(out, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), "configVersion") || !strings.Contains(string(raw), "configDigest") {
		t.Fatal("wrong metadata contract")
	}
	if path := os.Getenv("HAPPY_OWNED_CF_EVIDENCE_DTO"); path != "" {
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestCloudflareDNSGenericConfigPublicDTO(t *testing.T) {
	g, p := profileGateway(t)
	defer g.Close()
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, cloudflareConfigSpec())
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(p, plan.ID, "typed-config-only")
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "" || job.Operation != "" || job.Version != plan.Version+1 || job.Status != "succeeded" {
		t.Fatal("generic config contract changed")
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	out := struct {
		Plan  Plan  `json:"plan"`
		Job   Job   `json:"job"`
		State State `json:"state"`
	}{plan, job, state}
	raw, e := json.MarshalIndent(out, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), p.Session) {
		t.Fatal("session leaked")
	}
	if path := os.Getenv("HAPPY_OWNED_CF_CONFIG_DTO"); path != "" {
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
