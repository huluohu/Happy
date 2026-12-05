package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func transferDiskFixture(t *testing.T, schema int) diskState {
	t.Helper()
	book := fixtureIdentity(t)
	return diskState{State: State{Schema: schema, Services: []Spec{}, Snapshots: []ConfigSnapshot{}, Jobs: []Job{}, Audit: []Audit{}}, Identity: &book, Keys: map[string]string{}}
}

// These cases catch loss of the format floor when only retained history has a policy.
func TestHTTPTransferSchema17(t *testing.T) {
	for _, historyOnly := range []bool{false, true} {
		s := transferDiskFixture(t, 16)
		if historyOnly {
			s.Snapshots = []ConfigSnapshot{{Services: []Spec{transferSpecFixture()}}}
		} else {
			s.Services = []Spec{transferSpecFixture()}
		}
		if !stateHasHTTPTransfer(s) || validateStateFeatureSchema(s) == nil {
			t.Fatal("schema16 accepted transfer authority")
		}
		raiseStateFeatureSchema(&s)
		if s.Schema != 17 || validateStateFeatureSchema(s) != nil || !validFrontendTLSPolicies(s) {
			t.Fatal("transfer floor not raised", s.Schema)
		}
		for _, schema := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16} {
			bad := clone(s)
			bad.Schema = schema
			raw, e := json.Marshal(bad)
			if e != nil {
				t.Fatal(e)
			}
			var decoded diskState
			if json.Unmarshal(raw, &decoded) == nil {
				t.Fatalf("private codec accepted feature below floor %d", schema)
			}
			if _, e := localDecodeState(raw); e == nil || inspectRecoveryState(raw).Format != "invalid" {
				t.Fatalf("private/recovery route accepted feature below floor %d", schema)
			}
			path := filepath.Join(t.TempDir(), "state.json")
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := load(path); e == nil {
				t.Fatalf("ordinary load accepted feature below floor %d", schema)
			}
		}
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		var decoded diskState
		if e := json.Unmarshal(raw, &decoded); e != nil || decoded.Schema != 17 || !stateHasHTTPTransfer(decoded) {
			t.Fatal("schema17 private codec lost policy", e)
		}
		if decoded, e := localDecodeState(raw); e != nil || decoded.Schema != 17 || !stateHasHTTPTransfer(decoded) {
			t.Fatal("schema17 private decode failed", e)
		}
		if got := inspectRecoveryState(raw); got.Format != "enrolled" || got.Schema != 17 {
			t.Fatal("schema17 recovery inspection unavailable", got)
		}
		path := filepath.Join(localPrivateDir(t), "state.json")
		if e := save(path, s); e != nil {
			t.Fatal(e)
		}
		if decoded, e := load(path); e != nil || decoded.Schema != 17 || !stateHasHTTPTransfer(decoded) {
			t.Fatal("schema17 ordinary load failed", e)
		}
		if e := writeIdentityMarker(path); e != nil {
			t.Fatal(e)
		}
		custody, e := OpenLocalIdentity(path, localPolicy(t))
		if e != nil {
			t.Fatal("schema17 offline identity route failed", path, e)
		}
		custody.Close()
		// A bad retained policy must not hide behind a correct schema number.
		if historyOnly {
			s.Snapshots[0].Services[0].HTTPTransfer.UploadSeconds = 121
		} else {
			s.Services[0].HTTPTransfer.UploadSeconds = 121
		}
		if validateStateFeatureSchema(s) == nil {
			t.Fatal("invalid current/history transfer policy accepted")
		}
	}
}

func TestHTTPTransferSchemaLegacyCompatibility(t *testing.T) {
	s := transferDiskFixture(t, 3)
	for _, schema := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16} {
		legacy := s
		legacy.Schema = schema
		if schema < 3 {
			legacy.Identity = nil
		}
		raiseStateFeatureSchema(&legacy)
		if legacy.Schema != schema || stateHasHTTPTransfer(legacy) {
			t.Fatal("legacy data automatically upgraded", schema, legacy.Schema)
		}
		raw, e := json.Marshal(legacy)
		if e != nil {
			t.Fatal(e)
		}
		var decoded diskState
		if e := json.Unmarshal(raw, &decoded); e != nil {
			t.Fatal("supported legacy private codec rejected", schema, e)
		}
		if _, e := localDecodeState(raw); e != nil || inspectRecoveryState(raw).Format == "invalid" {
			t.Fatal("supported legacy private/recovery rejected", schema, e)
		}
	}
	for _, schema := range []int{0, 13, 14, 15, 19} {
		bad := s
		bad.Schema = schema
		raiseStateFeatureSchema(&bad)
		if bad.Schema != schema || validateStateFeatureSchema(bad) == nil {
			t.Fatal("unsupported format reinterpreted", schema)
		}
		raw, _ := json.Marshal(bad)
		var decoded diskState
		if json.Unmarshal(raw, &decoded) == nil {
			t.Fatal("unsupported format decoded", schema)
		}
		if _, e := localDecodeState(raw); e == nil || inspectRecoveryState(raw).Format != "invalid" {
			t.Fatal("unsupported format accepted privately", schema)
		}
	}
	s.Schema = 12
	s.Services = []Spec{{Kind: "static", StaticPolicy: &StaticSitePolicy{Version: "rebuild-v1", CacheMode: "no-store"}}}
	raiseStateFeatureSchema(&s)
	if s.Schema != 16 {
		t.Fatal("old rebuild feature needlessly raised to17", s.Schema)
	}
}

func TestHTTPTransferSchemaRemovalAndIdentityWrite(t *testing.T) {
	g, owner, _ := accessGateway(t)
	s := transferSpecFixture()
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "transfer-schema-create"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	s.HTTPTransfer = nil
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "transfer-schema-remove"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if g.state.Schema != 17 || g.state.Services[0].HTTPTransfer != nil || !stateHasHTTPTransfer(g.state) {
		t.Fatal("removal erased historical floor")
	}
	profile, e := g.PreviewAccountChange(owner, AccountDraft{Operation: "profile", DisplayName: "Transfer fixture owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteAccountChange(owner, profile.ID, "transfer-profile-schema"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := localDecodeState(raw)
	if e != nil || decoded.Schema != 17 || !stateHasHTTPTransfer(decoded) || inspectRecoveryState(raw).Format != "enrolled" {
		t.Fatal("identity write lost schema17 history", e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("schema17 restart failed", e)
	}
	defer reopened.Close()
	if reopened.state.Schema != 17 || !stateHasHTTPTransfer(reopened.state) || reopened.state.Services[0].HTTPTransfer != nil {
		t.Fatal("schema17 restart lost history-only authority")
	}
}

func TestHTTPTransferSchemaRequiresEnrolledIdentity(t *testing.T) {
	g := openTest(t)
	_, e := g.Preview(owner, transferSpecFixture())
	code(t, e, "identity_uninitialized")
	if g.state.Schema != 2 || len(g.state.Services) != 0 {
		t.Fatal("uninitialized preview changed durable format")
	}
}

// Journal candidates use the same schema floor, without creating recovery authority.
func TestHTTPTransferSchemaLocalJournal(t *testing.T) {
	for _, historyOnly := range []bool{false, true} {
		s := transferDiskFixture(t, 17)
		if historyOnly {
			s.Snapshots = []ConfigSnapshot{{Services: []Spec{transferSpecFixture()}}}
		} else {
			s.Services = []Spec{transferSpecFixture()}
		}
		account := s.Identity.Accounts()[0]
		plan := LocalIdentityPlan{ID: "transfer-journal-plan", Actor: account.ID, Operation: "identity.local_initialize", Digest: "synthetic-transfer-journal-digest", After: account}
		s.Jobs = []Job{{ID: "transfer-journal-job", PlanID: plan.ID, Actor: plan.Actor, Operation: plan.Operation, Digest: plan.Digest, Status: "succeeded"}}
		s.Audit = []Audit{{JobID: "transfer-journal-job", Actor: plan.Actor, Action: plan.Operation, Digest: plan.Digest, Status: "succeeded"}}
		for _, schema := range []int{17, 16} {
			s.Schema = schema
			raw, e := json.Marshal(s)
			if e != nil {
				t.Fatal(e)
			}
			journal, e := encodeLocalJournal(localJournalPayload{Schema: 1, SourceHash: strings.Repeat("0", 64), Candidate: raw, Plan: plan})
			if e != nil {
				t.Fatal(e)
			}
			if _, e := parseLocalJournal(journal); (e == nil) != (schema == 17) {
				t.Fatal("journal candidate lost current/history format floor", schema, historyOnly, e)
			}
		}
	}
}
