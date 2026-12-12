package native

import (
	"encoding/json"
	"slices"
	"testing"
)

func restartProfileFixture() (Release, restartWireV2) {
	m := fixtureManifest()
	selectRestartV2(&m)
	m.ReleaseID = "candidate-v2-" + m.SourceCommit
	m.Files[1].SHA256 = digest([]byte("helper"))
	raw, _ := json.Marshal(m)
	r := manifestRelease(m, digest(raw), "")
	r.Directory = ProductionPaths().Releases + "/" + r.ID + "-" + r.BinarySHA256[:16]
	w := restartWireV2{Profile: restartCLIV2, SourceCommit: m.SourceCommit}
	w.Result.ReadSchemas = slices.Clone(m.StateReadSchemas)
	w.Result.WriteCeiling = m.StateWriteCeiling
	w.Result.Inspection = enrolledInspection(1)
	w.Result.Inspection.Source.Schema = 36
	w.Result.Inspection.Candidate = w.Result.Inspection.Source
	return r, w
}

// Exercise the wire and admission boundary, not a simulated ServiceReader.
func TestNativeRestartV2WireAndReleaseBinding(t *testing.T) {
	r, w := restartProfileFixture()
	if !slices.Equal(inspectionArgumentsForRelease(testRelease()), inspectionArguments()) || !slices.Equal(inspectionArgumentsForRelease(r), []string{"--native-restart-inspect-v2"}) {
		t.Fatal("reader arguments")
	}
	legacy, _ := json.Marshal(w.Result.Inspection)
	if _, e := parseReleaseInspection(r, legacy); e == nil {
		t.Fatal("accepted bare report")
	}
	raw, _ := json.Marshal(w)
	if _, e := parseReleaseInspection(testRelease(), raw); e == nil {
		t.Fatal("accepted v2 bytes in v1")
	}
	if AdmitReleaseInspection(r, w.Result.Inspection, RestartAdmission) == nil {
		t.Fatal("unbound report")
	}
	i, e := parseReleaseInspection(r, raw)
	if e != nil {
		t.Fatal(e)
	}
	if e = AdmitReleaseInspection(r, i, RestartAdmission); e != nil {
		t.Fatal(e)
	}
	if AdmitInspection(i, RestartAdmission) == nil || AdmitReleaseInspection(r, i, UpgradeAdmission) == nil || AdmitReleaseInspection(testRelease(), i, RestartAdmission) == nil {
		t.Fatal("restart profile escaped its release")
	}
	other := r
	other.ManifestSHA256 = digest([]byte("different manifest"))
	if AdmitReleaseInspection(other, i, RestartAdmission) == nil {
		t.Fatal("accepted another release")
	}
	i.Source.Schema = 35
	i.Candidate = i.Source
	if AdmitReleaseInspection(r, i, RestartAdmission) == nil {
		t.Fatal("modified report accepted")
	}
	for _, schema := range []int{0, 1, 2, 13, 14, 15, 29, 30, 37} {
		w.Result.Inspection.Source.Schema = schema
		w.Result.Inspection.Candidate = w.Result.Inspection.Source
		raw, _ = json.Marshal(w)
		if got, e := parseReleaseInspection(r, raw); e == nil && AdmitReleaseInspection(r, got, RestartAdmission) == nil {
			t.Fatal("unsupported state", schema)
		}
	}
}

func TestNativeRestartV2ClosedTupleAndProgramRole(t *testing.T) {
	for _, change := range []func(*restartWireV2){
		func(w *restartWireV2) { w.Profile = cliProfile },
		func(w *restartWireV2) { w.SourceCommit = w.SourceCommit + "0" },
		func(w *restartWireV2) { w.Result.ReadSchemas[12] = 13 },
		func(w *restartWireV2) { w.Result.WriteCeiling++ },
		func(w *restartWireV2) { w.Result.Inspection.PendingJournal = true },
		func(w *restartWireV2) { w.Result.Inspection.GrantIssued = true },
		func(w *restartWireV2) { w.Result.Inspection.EnrolledFence = false },
		func(w *restartWireV2) {
			w.Result.Inspection.Blockers = append(w.Result.Inspection.Blockers, "unresolved_jobs")
		},
		func(w *restartWireV2) {
			w.Result.Inspection.Blockers = append(w.Result.Inspection.Blockers, "enrolled_marker_missing")
		},
	} {
		r, w := restartProfileFixture()
		change(&w)
		raw, _ := json.Marshal(w)
		if i, e := parseReleaseInspection(r, raw); e == nil && AdmitReleaseInspection(r, i, RestartAdmission) == nil {
			t.Fatal("invalid reader accepted")
		}
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.AdapterABI = 1 },
		func(m *Manifest) { m.Format = manifestFormat },
		func(m *Manifest) { m.CLIProfile = cliProfile },
		func(m *Manifest) { m.StateReadSchemas[12] = 13 },
		func(m *Manifest) { m.StateWriteCeiling = 19 },
		func(m *Manifest) { m.ReleaseSequence++ },
		func(m *Manifest) { m.ReleaseID = "other" },
		func(m *Manifest) { m.UpgradeFrom = []UpgradeFrom{{}} },
	} {
		r, _ := restartProfileFixture()
		change(&r.Manifest)
		if validateManifest(r.Manifest) == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
	r, _ := restartProfileFixture()
	m := r.Manifest
	b := binaryMetadata{OS: m.OS, Arch: m.Arch, ISA: m.ISA, GoVersion: m.GoVersion, MainPath: "happy.local/happy/cmd/happy", Revision: m.SourceCommit, CleanGit: true}
	if checkProgramIdentity("happy", b, m) != nil || checkProgramIdentity("happy-native", b, m) == nil {
		t.Fatal("wrong role")
	}
	b.CleanGit = false
	if checkProgramIdentity("happy", b, m) == nil {
		t.Fatal("unverified provenance")
	}
	b.CleanGit = true
	b.Revision = ""
	if checkProgramIdentity("happy", b, m) == nil {
		t.Fatal("missing revision")
	}
}
