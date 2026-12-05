package native

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var requiredCaseNames = []string{"enrolled-roundtrip", "retained-snapshots", "schema-rejection-13-15", "identity-marker-pending", "sidefiles-preserved", "feature-semantics", "cold-start-write", "restart-unresolved-history"}

func fixtureEvidence(old, next Manifest) CompatibilityEvidence {
	identity := func(m Manifest) ArtifactIdentity {
		var h string
		for _, f := range m.Files {
			if f.Path == "happy" {
				h = f.SHA256
			}
		}
		return ArtifactIdentity{SourceCommit: m.SourceCommit, SourceTree: m.SourceTree, BinarySHA256: h, CLIProfile: m.CLIProfile}
	}
	e := CompatibilityEvidence{Format: "happy-forward-evidence-v1", Old: identity(old), New: identity(next), OS: "linux", Arch: next.Arch, FixtureSuite: "native-forward-v1", FixtureSourceTree: strings.Repeat("3", 40), ExecutionKind: "actual-binaries", Execution: ExecutionRecord{Runner: "synthetic-validator-test-only", OS: "linux", Kernel: "synthetic-not-a-real-execution", Arch: next.Arch}, Cases: []CompatibilityCase{}, Verdict: "pass"}
	for _, name := range requiredCaseNames {
		e.Cases = append(e.Cases, CompatibilityCase{Name: name, Result: "pass", TraceSHA256: hashBytes([]byte("SYNTHETIC TEST TRACE " + name + "\n"))})
	}
	return e
}
func fixtureRelationInventory(t *testing.T) (BinaryInventory, Manifest, CompatibilityEvidence) {
	t.Helper()
	in := fixtureInventory(t, "amd64")
	var b bytes.Buffer
	next, err := BuildBundle(in, "release-2", 2, &b)
	if err != nil {
		t.Fatal(err)
	}
	old := next
	old.ReleaseID = "release-1"
	old.ReleaseSequence = 1
	old.SourceCommit = strings.Repeat("4", 40)
	old.SourceTree = strings.Repeat("5", 40)
	old.Files = append([]FileRecord{}, next.Files...)
	for i := range old.Files {
		if old.Files[i].Path == "happy" {
			old.Files[i].SHA256 = strings.Repeat("6", 64)
		}
	}
	e := fixtureEvidence(old, next)
	in.Predecessors = []Manifest{old}
	addEvidenceFiles(t, &in, e)
	return in, old, e
}
func addInventoryBytes(t *testing.T, in *BinaryInventory, name string, raw []byte) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	in.CompatibilityFiles = append(in.CompatibilityFiles, InventoryFile{Path: name, SourcePath: p, SHA256: hashBytes(raw), Size: int64(len(raw)), Mode: 0644})
}
func addEvidenceFiles(t *testing.T, in *BinaryInventory, e CompatibilityEvidence) {
	t.Helper()
	raw, _ := json.Marshal(e)
	addInventoryBytes(t, in, "compatibility/"+e.Old.BinarySHA256+"/"+e.New.BinarySHA256+".json", raw)
	for _, c := range e.Cases {
		addInventoryBytes(t, in, "compatibility/traces/"+c.TraceSHA256+".log", []byte("SYNTHETIC TEST TRACE "+c.Name+"\n"))
	}
}
func TestCompatibilityRequiresActualArtifactBinding(t *testing.T) {
	in, old, e := fixtureRelationInventory(t)
	var out bytes.Buffer
	next, err := BuildBundle(in, "release-2", 2, &out)
	if err != nil {
		t.Fatal(err)
	}
	// Matching metadata alone must not constitute evidence of artifact or trace custody.
	if err := ValidateCompatibility(old, next, e); err == nil {
		t.Fatal("unbound metadata accepted")
	}
	v, err := verifyBytes(t, out.Bytes(), hashBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckUpgradeRelation(old, v); err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(*CompatibilityEvidence){
		"old binary": func(e *CompatibilityEvidence) { e.Old.BinarySHA256 = strings.Repeat("a", 64) }, "new binary": func(e *CompatibilityEvidence) { e.New.BinarySHA256 = strings.Repeat("a", 64) },
		"old commit": func(e *CompatibilityEvidence) { e.Old.SourceCommit = strings.Repeat("a", 40) }, "new commit": func(e *CompatibilityEvidence) { e.New.SourceCommit = strings.Repeat("a", 40) },
		"old tree": func(e *CompatibilityEvidence) { e.Old.SourceTree = strings.Repeat("a", 40) }, "new tree": func(e *CompatibilityEvidence) { e.New.SourceTree = strings.Repeat("a", 40) },
		"arch": func(e *CompatibilityEvidence) { e.Arch = "arm64" }, "old profile": func(e *CompatibilityEvidence) { e.Old.CLIProfile = "future" }, "new profile": func(e *CompatibilityEvidence) { e.New.CLIProfile = "future" },
		"suite": func(e *CompatibilityEvidence) { e.FixtureSuite = "native-forward-v2" }, "fixture tree": func(e *CompatibilityEvidence) { e.FixtureSourceTree = "bad" },
		"missing case": func(e *CompatibilityEvidence) { e.Cases = e.Cases[:7] }, "unknown case": func(e *CompatibilityEvidence) { e.Cases[0].Name = "other" }, "duplicate case": func(e *CompatibilityEvidence) { e.Cases[1] = e.Cases[0] },
		"fail": func(e *CompatibilityEvidence) { e.Cases[0].Result = "fail" }, "skip": func(e *CompatibilityEvidence) { e.Cases[0].Result = "skipped" }, "verdict": func(e *CompatibilityEvidence) { e.Verdict = "fail" },
		"synthetic relation": func(e *CompatibilityEvidence) { e.ExecutionKind = "synthetic-relation" }, "execution OS": func(e *CompatibilityEvidence) { e.Execution.OS = "darwin" }, "execution arch": func(e *CompatibilityEvidence) { e.Execution.Arch = "arm64" }, "execution kernel": func(e *CompatibilityEvidence) { e.Execution.Kernel = "" }, "execution runner": func(e *CompatibilityEvidence) { e.Execution.Runner = "" },
		"trace hash": func(e *CompatibilityEvidence) { e.Cases[0].TraceSHA256 = strings.Repeat("a", 64) },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			in, _, e := fixtureRelationInventory(t)
			edit(&e)
			in.CompatibilityFiles = nil
			addEvidenceFiles(t, &in, e)
			var b bytes.Buffer
			if m, err := BuildBundle(in, "release-2", 2, &b); err == nil || m.Format != "" || b.Len() != 0 {
				t.Fatal("invalid relation published bundle")
			}
		})
	}
	t.Run("missing trace", func(t *testing.T) {
		in, _, _ := fixtureRelationInventory(t)
		in.CompatibilityFiles = in.CompatibilityFiles[:len(in.CompatibilityFiles)-1]
		var b bytes.Buffer
		if _, err := BuildBundle(in, "release-2", 2, &b); err == nil {
			t.Fatal("missing trace accepted")
		}
	})
	t.Run("alter trace bytes with updated inventory hash", func(t *testing.T) {
		in, _, _ := fixtureRelationInventory(t)
		f := &in.CompatibilityFiles[1]
		raw := []byte("altered trace")
		if err := os.WriteFile(f.SourcePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		f.Size = int64(len(raw))
		f.SHA256 = hashBytes(raw)
		var b bytes.Buffer
		if _, err := BuildBundle(in, "release-2", 2, &b); err == nil {
			t.Fatal("unbound trace bytes accepted")
		}
	})
	t.Run("closed evidence JSON", func(t *testing.T) {
		in, _, e := fixtureRelationInventory(t)
		raw, _ := json.Marshal(e)
		for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"format":`), []byte(`"Format":`), 1), bytes.Replace(raw, []byte(`"result":"pass"`), []byte(`"result":"pass","result":"pass"`), 1), bytes.Replace(raw, []byte(`"verdict":"pass"`), []byte(`"unknown":0,"verdict":"pass"`), 1)} {
			in.CompatibilityFiles = nil
			addInventoryBytes(t, &in, "compatibility/"+e.Old.BinarySHA256+"/"+e.New.BinarySHA256+".json", bad)
			var b bytes.Buffer
			if _, err := BuildBundle(in, "release-2", 2, &b); err == nil {
				t.Fatal("ambiguous evidence accepted")
			}
		}
	})
}
func TestSameSchemaDoesNotAuthorizeUpgrade(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	var a, b bytes.Buffer
	old, err := BuildBundle(in, "release-1", 1, &a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildBundle(in, "release-2", 2, &b); err != nil {
		t.Fatal(err)
	}
	v, err := verifyBytes(t, b.Bytes(), hashBytes(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if CheckUpgradeRelation(old, v) == nil {
		t.Fatal("schema equality authorized upgrade")
	}
	in, _, e := fixtureRelationInventory(t)
	e.New.BinarySHA256 = strings.Repeat("a", 64)
	in.CompatibilityFiles = nil
	addEvidenceFiles(t, &in, e)
	var out bytes.Buffer
	if _, err := BuildBundle(in, "release-2", 2, &out); err == nil {
		t.Fatal("unbound evidence authorized upgrade")
	}
}

func TestCompatibilityUpgradeIdentityRules(t *testing.T) {
	raw, m := fixtureBundle(t, "amd64")
	v, err := verifyBytes(t, raw, hashBytes(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckUpgradeRelation(m, v); err != nil {
		t.Fatalf("same verified artifact not a no-op: %v", err)
	}
	for name, edit := range map[string]func(*Manifest){"same ID different hash": func(m *Manifest) { m.Files[0].SHA256 = strings.Repeat("a", 64) }, "same ID different sequence": func(m *Manifest) { m.ReleaseSequence = 2 }, "same sequence different release": func(m *Manifest) { m.ReleaseID = "other" }, "backward": func(m *Manifest) { m.ReleaseID = "other"; m.ReleaseSequence = 3 }, "unknown": func(m *Manifest) { m.ReleaseID = "other"; m.ReleaseSequence = 0 }} {
		t.Run(name, func(t *testing.T) {
			old := m
			old.Files = append([]FileRecord{}, m.Files...)
			edit(&old)
			if CheckUpgradeRelation(old, v) == nil {
				t.Fatal("ambiguous relation accepted")
			}
		})
	}
	for name, edit := range map[string]func(*BinaryInventory){"unused predecessor": func(in *BinaryInventory) { in.CompatibilityFiles = nil }, "missing predecessor": func(in *BinaryInventory) { in.Predecessors = nil }, "duplicate predecessor": func(in *BinaryInventory) { in.Predecessors = append(in.Predecessors, in.Predecessors[0]) }, "too many predecessors": func(in *BinaryInventory) {
		for len(in.Predecessors) < 33 {
			in.Predecessors = append(in.Predecessors, in.Predecessors[0])
		}
	}} {
		t.Run(name, func(t *testing.T) {
			in, _, _ := fixtureRelationInventory(t)
			edit(&in)
			var b bytes.Buffer
			if _, err := BuildBundle(in, "release-2", 2, &b); err == nil {
				t.Fatal("invalid predecessor set accepted")
			}
		})
	}
}

func TestCompatibilityClosedDirectUnmarshal(t *testing.T) {
	_, _, e := fixtureRelationInventory(t)
	raw, _ := json.Marshal(e)
	for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"format":`), []byte(`"Format":`), 1), bytes.Replace(raw, []byte(`"result":"pass"`), []byte(`"result":"pass","result":"pass"`), 1), bytes.Replace(raw, []byte(`"verdict":"pass"`), []byte(`"unknown":0,"verdict":"pass"`), 1)} {
		var out CompatibilityEvidence
		if err := json.Unmarshal(bad, &out); err == nil {
			t.Fatal("direct consumer accepted ambiguous evidence")
		}
	}
}
func TestCompatibilityRejectsBoundMetadataMutation(t *testing.T) {
	in, old, _ := fixtureRelationInventory(t)
	var out bytes.Buffer
	if _, err := BuildBundle(in, "release-2", 2, &out); err != nil {
		t.Fatal(err)
	}
	v, err := verifyBytes(t, out.Bytes(), hashBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := v.evidence[0]
	e.Cases = append([]CompatibilityCase{}, e.Cases...)
	e.Execution.Kernel = "different-but-valid-record"
	if ValidateCompatibility(old, v.Manifest, e) == nil {
		t.Fatal("mutated bound evidence accepted")
	}
	v.Manifest.ReleaseSequence++
	if CheckUpgradeRelation(old, v) == nil {
		t.Fatal("mutated verified manifest accepted")
	}
	if CheckUpgradeRelation(old, &VerifiedBundle{Manifest: old}) == nil {
		t.Fatal("forged verified bundle accepted")
	}
}

func TestCompatibilityRejectsMutatedVerifiedArchiveIdentity(t *testing.T) {
	raw, m := fixtureBundle(t, "amd64")
	v, err := verifyBytes(t, raw, hashBytes(raw))
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Open(v.Archive.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	edits := map[string]func(*VerifiedBundle){
		"nil descriptor":                        func(v *VerifiedBundle) { v.Archive = nil },
		"replacement descriptor for same bytes": func(v *VerifiedBundle) { v.Archive = replacement },
		"archive digest":                        func(v *VerifiedBundle) { v.ArchiveSHA256 = strings.Repeat("a", 64) },
		"archive size":                          func(v *VerifiedBundle) { v.ArchiveSize++ },
		"manifest digest":                       func(v *VerifiedBundle) { v.ManifestSHA256 = strings.Repeat("a", 64) },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			copy := *v
			edit(&copy)
			if err := CheckUpgradeRelation(m, &copy); err == nil {
				t.Fatal("mutated public archive identity authorized no-op")
			}
		})
	}
	in, old, _ := fixtureRelationInventory(t)
	var b bytes.Buffer
	if _, err := BuildBundle(in, "release-2", 2, &b); err != nil {
		t.Fatal(err)
	}
	forward, err := verifyBytes(t, b.Bytes(), hashBytes(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	forward.Archive = nil
	if err := CheckUpgradeRelation(old, forward); err == nil {
		t.Fatal("mutated public archive identity authorized forward relation")
	}
}
