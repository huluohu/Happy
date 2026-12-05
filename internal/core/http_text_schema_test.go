package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func textDiskFixture(book identity.Book, schema int) diskState {
	return diskState{State: State{Schema: schema, Services: []Spec{}, Snapshots: []ConfigSnapshot{}, Jobs: []Job{}, Audit: []Audit{}}, Identity: &book, Keys: map[string]string{}}
}
func textGuardFixture(s *diskState) {
	j := Job{Operation: fileInitializeOperation, ID: strings.Repeat("b", 48), PlanID: strings.Repeat("c", 48), Digest: strings.Repeat("d", 64), Actor: s.Identity.Accounts()[0].ID, Status: "succeeded", Version: 0, At: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)}
	s.Jobs = append(s.Jobs, j)
	s.Keys[j.Actor+":"+fileInitKey()] = j.ID
	s.PrivateFiles = &privateFilesGuard{Schema: 1, StoreID: "fs-" + strings.Repeat("a", 32), Phase: "ready", PlanID: j.PlanID, JobID: j.ID}
}
func textImage(t *testing.T, s diskState) []byte {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func textClone(t *testing.T, s diskState) diskState {
	t.Helper()
	var out diskState
	if e := json.Unmarshal(textImage(t, s), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestHTTPTextSchemaFloor(t *testing.T) {
	book := fixtureIdentity(t)
	for _, history := range []bool{false, true} {
		s := textDiskFixture(book, 18)
		if history {
			s.Snapshots = []ConfigSnapshot{{Services: []Spec{textSpecFixture()}}}
		} else {
			s.Services = []Spec{textSpecFixture()}
		}
		if !stateHasHTTPText(s) {
			t.Fatal("text scan missed current/history")
		}
		for schema := 1; schema <= 19; schema++ {
			s.Schema = schema
			if schema == 19 {
				textGuardFixture(&s)
			}
			raw := textImage(t, s)
			var out diskState
			if json.Unmarshal(raw, &out) == nil {
				t.Fatalf("text below floor %d", schema)
			}
			if _, e := localDecodeState(raw); e == nil || inspectRecoveryState(raw).Format != "invalid" {
				t.Fatalf("private/recovery admitted text below floor %d", schema)
			}
		}
		s.Schema = 18
		s.PrivateFiles, s.Jobs, s.Keys = nil, []Job{}, map[string]string{}
		raiseStateFeatureSchema(&s)
		if s.Schema != httpTextFeatureSchema || validateStateFeatureSchema(s) != nil || !validFrontendTLSPolicies(s) {
			t.Fatal("text schema floor not raised", s.Schema)
		}
		raw := textImage(t, s)
		if out, e := localDecodeState(raw); e != nil || out.Schema != 20 || !stateHasHTTPText(out) {
			t.Fatal("schema20 private decode", e)
		}
		if got := inspectRecoveryState(raw); got.Format != "enrolled" || got.Schema != 20 {
			t.Fatal("schema20 inspection", got)
		}
		if history {
			s.Snapshots[0].Services[0].HTTPText.Body = "\r"
		} else {
			s.Services[0].HTTPText.Version = "unknown"
		}
		if validateStateFeatureSchema(s) == nil {
			t.Fatal("invalid retained policy accepted")
		}
	}
	for _, schema := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19} {
		s := textDiskFixture(book, schema)
		if schema < 3 {
			s.Identity = nil
		}
		if schema == 19 {
			textGuardFixture(&s)
		}
		raiseStateFeatureSchema(&s)
		if s.Schema != schema {
			t.Fatal("no-text schema raised", schema, s.Schema)
		}
		raw := textImage(t, s)
		if _, e := localDecodeState(raw); e != nil || inspectRecoveryState(raw).Format == "invalid" {
			t.Fatal("old eligible image rejected", schema, e)
		}
	}
	for _, schema := range []int{0, 13, 14, 15, 21} {
		s := textDiskFixture(book, schema)
		raiseStateFeatureSchema(&s)
		if s.Schema != schema || validateStateFeatureSchema(s) == nil {
			t.Fatal("unsupported schema reinterpreted", schema)
		}
	}
}

func TestHTTPTextSchemaEnrolledStorage(t *testing.T) {
	book := fixtureIdentity(t)
	for _, withText := range []bool{false, true} {
		s := textDiskFixture(book, 20)
		if withText {
			svc := textSpecFixture()
			svc.Listen = freeAddress(t)
			svc.Enabled = true
			s.Services = []Spec{svc}
		}
		valid := textImage(t, s)
		for _, mode := range []string{"missing-identity", "null-identity", "invalid-identity", "missing-marker", "malformed-marker"} {
			t.Run(fmt.Sprintf("text-%t/%s", withText, mode), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				var fields map[string]json.RawMessage
				if e := json.Unmarshal(valid, &fields); e != nil {
					t.Fatal(e)
				}
				switch mode {
				case "missing-identity":
					delete(fields, "identity")
				case "null-identity":
					fields["identity"] = json.RawMessage("null")
				case "invalid-identity":
					fields["identity"] = json.RawMessage(`{"schema":1}`)
				}
				raw, e := json.Marshal(fields)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
				if mode != "missing-marker" {
					marker := identityMarker
					if mode == "malformed-marker" {
						marker = "invalid\n"
					}
					if e = os.WriteFile(path+".identity-required", []byte(marker), 0600); e != nil {
						t.Fatal(e)
					}
				}
				reopened, e := Open(path)
				if reopened != nil {
					reopened.Close()
				}
				code(t, e, "identity_recovery_required")
				after, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(raw, after) {
					t.Fatal("rejected image rewritten", e)
				}
				if mode == "missing-marker" {
					if _, e = os.Lstat(path + ".identity-required"); !os.IsNotExist(e) {
						t.Fatal("marker synthesized", e)
					}
				}
				if withText {
					conn, e := net.DialTimeout("tcp4", s.Services[0].Listen, 50*time.Millisecond)
					if e == nil {
						conn.Close()
						t.Fatal("invalid enrollment opened listener")
					}
				}
			})
		}
	}
	s := textDiskFixture(book, 20)
	path := filepath.Join(t.TempDir(), "state.json")
	if e := save(path, s); e != nil {
		t.Fatal(e)
	}
	if e := writeIdentityMarker(path); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("schema20 without text/guard should reopen", e)
	}
	reopened.Close()
	// A marker cannot be reinterpreted as permission to reopen a legacy identity-free image.
	s.Schema = 2
	s.Identity = nil
	if e = save(path, s); e != nil {
		t.Fatal(e)
	}
	if g, e := Open(path); e == nil {
		g.Close()
		t.Fatal("marker/identity mismatch accepted")
	}
}

func TestHTTPTextPrivateFilesCompatibility(t *testing.T) {
	book := fixtureIdentity(t)
	s := textDiskFixture(book, 20)
	if validatePrivateFilesState(s) != nil {
		t.Fatal("schema20 spuriously requires guard")
	}
	s.Schema = 19
	code(t, validatePrivateFilesState(s), "feature_schema_invalid")
	textGuardFixture(&s)
	if e := validatePrivateFilesState(s); e != nil {
		t.Fatal(e)
	}
	s.Services = []Spec{textSpecFixture()}
	raiseStateFeatureSchema(&s)
	if s.Schema != 20 || validatePrivateFilesState(s) != nil {
		t.Fatal("files first then text")
	}
	raw := textImage(t, s)
	out, e := localDecodeState(raw)
	if e != nil || !reflect.DeepEqual(s.PrivateFiles, out.PrivateFiles) {
		t.Fatal("schema20 guard lost", e)
	}
	for _, mode := range []string{"missing-guard", "wrong-schema", "wrong-job", "wrong-key", "phase", "extra-initializer"} {
		bad := textClone(t, s)
		switch mode {
		case "missing-guard":
			bad.PrivateFiles = nil
		case "wrong-schema":
			bad.Schema = 21
		case "wrong-job":
			bad.PrivateFiles.JobID = strings.Repeat("e", 48)
		case "wrong-key":
			bad.Keys = map[string]string{}
		case "phase":
			bad.PrivateFiles.Phase = "other"
		case "extra-initializer":
			j := bad.Jobs[0]
			j.ID = strings.Repeat("f", 48)
			bad.Jobs = append(bad.Jobs, j)
		}
		if validatePrivateFilesState(bad) == nil {
			t.Fatal("initializer binding weakened", mode)
		}
	}
	var envelope map[string]json.RawMessage
	if e = json.Unmarshal(raw, &envelope); e != nil {
		t.Fatal(e)
	}
	for _, guard := range []string{"null", `{"schema":1}`, strings.Replace(string(envelope["privateFiles"]), `"schema":1`, `"schema":1,"schema":1`, 1)} {
		envelope["privateFiles"] = json.RawMessage(guard)
		bad, e := json.Marshal(envelope)
		if e != nil {
			t.Fatal(e)
		}
		var image diskState
		if json.Unmarshal(bad, &image) == nil {
			t.Fatal("malformed guard accepted")
		}
	}
	// These observational refusal cases do not open or adopt a private store.
	path := filepath.Join(t.TempDir(), "state.json")
	if _, e = inspectFileCompanion(path, s); e == nil {
		t.Fatal("ready guard without companion accepted")
	}
	noGuard := textDiskFixture(book, 20)
	if e = os.Mkdir(filepath.Join(filepath.Dir(path), privateFileRootName), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = inspectFileCompanion(path, noGuard); e == nil {
		t.Fatal("orphan companion adopted")
	}
	// Wire floors are independent of the main state's monotonic current schema.
	if privateFilesSchema != 19 {
		t.Fatal("initializer minimum changed")
	}
	plan := filebrowser.InitPlan{StoreID: "fs-" + strings.Repeat("a", 32), SchemaFloor: privateFilesSchema}
	initial, e := filebrowser.InitialImage(plan.StoreID)
	if e != nil {
		t.Fatal(e)
	}
	var catalog map[string]json.RawMessage
	if e = json.Unmarshal(initial, &catalog); e != nil {
		t.Fatal(e)
	}
	var format int
	if e = json.Unmarshal(catalog["schema"], &format); e != nil || format != 1 {
		t.Fatal("catalog format changed", e)
	}
}

func TestHTTPTextSchemaNeverDowngrades(t *testing.T) {
	g, p := textGateway(t)
	s := textSpecFixture()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(p, plan.ID, "text-schema-save"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if g.state.Schema != 20 {
		t.Fatal("first text save lacks20", g.state.Schema)
	}
	proxy := Spec{Kind: "http", Name: s.Name, Listen: s.Listen, Target: "127.0.0.1:19090"}
	removed, e := g.Preview(p, proxy)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(p, removed.ID, "text-schema-remove"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if g.state.Schema != 20 || g.state.Services[0].HTTPText != nil || !stateHasHTTPText(g.state) {
		t.Fatal("text removal erased history floor")
	}

	for i := 0; i < 2; i++ {
		account := g.state.Identity.Accounts()[0]
		account.DisplayName = fmt.Sprintf("Text owner %d", i)
		account.ID, account.Revision, account.AuthVersion = "", 0, 0
		if e := g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: p.Actor, Account: account}); e != nil {
			t.Fatal(e)
		}
		if g.state.Schema != 20 {
			t.Fatal("identity write downgraded")
		}
	}
	current := textClone(t, g.state)
	textGuardFixture(&current)
	for i := 0; i < 3; i++ {
		raiseStateFeatureSchema(&current)
		frontendGroupSchema(&current)
		domainPatternSchema(&current)
		backendDNSSchema(&current)
		if current.Schema != 20 {
			t.Fatal("feature/TLS mutation downgraded", current.Schema)
		}
	}
	// Exact stop preserves the complete policy while changed content cannot borrow reserve.
	before := textSpecFixture()
	before.Enabled = true
	stopped := copySpec(before)
	stopped.Enabled = false
	if after, ok := exactStopAfter(before, stopped); !ok || after.HTTPText.Body != before.HTTPText.Body || after.UpstreamScheme != "" {
		t.Fatal("exact text stop changed policy")
	}
	stopped.HTTPText.Body = "different"
	if _, ok := exactStopAfter(before, stopped); ok {
		t.Fatal("changed body borrowed stop reserve")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen20", e)
	}
	defer reopened.Close()
	if reopened.state.Schema != 20 {
		t.Fatal("reopen downgraded")
	}
}
func TestHTTPTextSummaryRedactsBody(t *testing.T) {
	s := textSpecFixture()
	s.HTTPText.Status = 503
	s.HTTPText.Body = "synthetic-body-only-unique-标记\n"
	summaries := SummarizeServices([]Spec{s})
	if len(summaries) != 1 || summaries[0].HTTPText == nil {
		t.Fatal("text summary missing")
	}
	got := summaries[0]
	hash := sha256.Sum256([]byte(s.HTTPText.Body))
	if got.HTTPText.Version != "constant-v1" || got.HTTPText.Status != 503 || got.HTTPText.BodyBytes != len(s.HTTPText.Body) || got.HTTPText.BodySHA256 != hex.EncodeToString(hash[:]) || got.UpstreamScheme != "" {
		t.Fatal("text metadata incorrect")
	}
	raw, e := json.Marshal(got)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte("synthetic-body-only-unique")) || bytes.Contains(raw, []byte(`"body":`)) {
		t.Fatal("body entered summary")
	}
	got.HTTPText.Status = 400
	if s.HTTPText.Status != 503 {
		t.Fatal("summary aliases policy")
	}
}
