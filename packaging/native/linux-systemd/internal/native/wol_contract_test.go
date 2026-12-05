package native

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestStateContractLegacy17AndCurrent18(t *testing.T) {
	legacy := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17}
	current := append(append([]int{}, legacy...), 18)
	for _, c := range []struct {
		name    string
		reads   []int
		ceiling int
		profile string
		valid   bool
	}{
		{"legacy", legacy, 17, cliProfile, true}, {"current", current, 18, cliProfile, true},
		{"old-reads-new-ceiling", legacy, 18, cliProfile, false}, {"new-reads-old-ceiling", current, 17, cliProfile, false},
		{"wrong-ceiling", current, 19, cliProfile, false}, {"wrong-profile", current, 18, "happy-future-v2", false},
		{"incomplete", current[1:], 18, cliProfile, false}, {"reordered", []int{2, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18}, 18, cliProfile, false},
		{"duplicate", append(append([]int{}, current...), 18), 18, cliProfile, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := fixtureManifest()
			m.StateReadSchemas = c.reads
			m.StateWriteCeiling = c.ceiling
			m.CLIProfile = c.profile
			raw, _ := json.Marshal(m)
			_, err := parseManifest(raw)
			if (err == nil) != c.valid {
				t.Fatalf("valid=%v: %v", c.valid, err)
			}
		})
	}
	for _, unsupported := range []int{13, 14, 15} {
		m := fixtureManifest()
		m.StateReadSchemas = append(append([]int{}, current...), unsupported)
		m.StateWriteCeiling = 18
		if validateManifest(m) == nil {
			t.Fatal("unsupported schema accepted", unsupported)
		}
	}
}

func TestBuildDeclares19CapabilityNotForcedRuntimeSchema(t *testing.T) {
	var out bytes.Buffer
	next, err := BuildBundle(fixtureInventory(t, "amd64"), "schema18", 2, &out)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19}
	if !reflect.DeepEqual(next.StateReadSchemas, want) || next.StateWriteCeiling != 19 || next.CLIProfile != "happy-060bf561-v1" {
		t.Fatalf("new capability: %+v", next)
	}
	if len(next.UpgradeFrom) != 0 {
		t.Fatal("no actual compatibility evidence; upgradeFrom must stay empty")
	}
	// Capability does not require an older no-WoL runtime to become schema18.
	for _, schema := range []int{3, 12, 16, 17, 18} {
		r := enrolledInspection(0)
		r.Source.Schema = schema
		r.Candidate = r.Source
		if err := AdmitInspection(r, RestartAdmission); err != nil {
			t.Fatalf("runtime schema %d: %v", schema, err)
		}
	}
}

func TestCompatibilityLegacy17PredecessorCurrent18(t *testing.T) {
	old := fixtureManifest()
	next := fixtureManifest()
	next.StateReadSchemas = append(append([]int{}, old.StateReadSchemas...), 18)
	next.StateWriteCeiling = 18
	next.ReleaseID = "current18"
	next.ReleaseSequence = 2
	e := fixtureEvidence(old, next)
	if err := ValidateCompatibility(old, next, e); err == nil || !strings.Contains(err.Error(), "artifacts not bound") {
		t.Fatalf("both manifests must validate before evidence custody: %v", err)
	}
	// Synthetic byte-bound validator evidence is not Linux execution qualification.
	in := fixtureInventory(t, "amd64")
	var out bytes.Buffer
	next, err := BuildBundle(in, "current18", 2, &out)
	if err != nil {
		t.Fatal(err)
	}
	e = fixtureEvidence(old, next)
	in.Predecessors = []Manifest{old}
	addEvidenceFiles(t, &in, e)
	out.Reset()
	if _, err = BuildBundle(in, "current18", 2, &out); err != nil {
		t.Fatal(err)
	}
	verified, err := verifyBytes(t, out.Bytes(), hashBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckUpgradeRelation(old, verified); err != nil {
		t.Fatal(err)
	}
	old.Arch = "arm64"
	old.ISA = "v8.0"
	if CheckUpgradeRelation(old, verified) == nil {
		t.Fatal("architecture mutation accepted")
	}
}

func TestSchema18InspectionHistoricalUnknown(t *testing.T) {
	// Projection fixtures only. Core tests independently exercise real synthetic
	// gateway acknowledgment and later-success persistence without resolving history.
	for _, stage := range []string{"running", "unknown", "acknowledged", "later-success", "old-profile-kind-changed"} {
		t.Run(stage, func(t *testing.T) {
			r := enrolledInspection(1)
			r.Source.Schema = 18
			r.Candidate = r.Source
			raw, _ := json.Marshal(r)
			got, err := ParseInspection(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = AdmitInspection(got, RestartAdmission); err != nil {
				t.Fatal(err)
			}
			if err = AdmitInspection(got, UpgradeAdmission); err != errUpgradeUnresolvedJobs {
				t.Fatalf("retained unknown must refuse upgrade: %v", err)
			}
			after, _ := json.Marshal(got)
			if !bytes.Equal(raw, after) {
				t.Fatal("inspection changed history")
			}
		})
	}
}
