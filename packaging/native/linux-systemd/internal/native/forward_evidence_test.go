package native

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Synthetic parser/identity fixtures only: no claim of qualification.
func TestNativeForwardEvidenceBindsExactOldManifestAndBothHelpers(t *testing.T) {
	old, _ := restartProfileFixture()
	target, _ := restartProfileFixture()
	next := target.Manifest
	next.SourceCommit = strings.Repeat("a", 40)
	next.SourceTree = strings.Repeat("b", 40)
	next.Format = "happy-native-linux-forward-v2"
	next.ReleaseID = "forward-v2-" + next.SourceCommit
	next.ReleaseSequence = 2
	next.Files[0].SHA256 = strings.Repeat("9", 64)
	next.Files[1].SHA256 = strings.Repeat("d", 64)
	oldRaw, err := json.Marshal(old.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	raw, files, err := forwardEvidenceFixture(old.Manifest, next, digest(oldRaw), strings.Repeat("c", 40))
	if err != nil {
		t.Fatal(err)
	}
	next.UpgradeFrom = []UpgradeFrom{{ReleaseID: old.Manifest.ReleaseID, BinarySHA256: binaryHash(old.Manifest), CompatibilityEvidenceSHA256: digest(raw)}}
	if err := validateNativeForwardEvidence(old.Manifest, next, raw, files); err != nil {
		t.Fatalf("exact old manifest, helpers, artifacts and reviewed cases accepted: %v", err)
	}
	oldOther := old.Manifest
	oldOther.Files = append([]FileRecord{}, oldOther.Files...)
	oldOther.Files[1].SHA256 = strings.Repeat("f", 64)
	if err := validateNativeForwardEvidence(oldOther, next, raw, files); err == nil {
		t.Fatal("different installed helper accepted")
	}
	nextOther := next
	nextOther.Files = append([]FileRecord{}, nextOther.Files...)
	nextOther.Files[1].SHA256 = strings.Repeat("e", 64)
	if err := validateNativeForwardEvidence(old.Manifest, nextOther, raw, files); err == nil {
		t.Fatal("different candidate helper accepted")
	}
	noTraces := map[string]FileRecord{}
	for name, file := range files {
		if name == evidencePath(binaryHash(old.Manifest), binaryHash(next)) {
			noTraces[name] = file
		}
	}
	if err := validateNativeForwardEvidence(old.Manifest, next, raw, noTraces); err == nil {
		t.Fatal("candidate accepted without actual archived trace members")
	}
	mutated := append(append([]byte{}, raw...), ' ')
	if err := validateNativeForwardEvidence(old.Manifest, next, mutated, files); err == nil {
		t.Fatal("modified or noncanonical evidence accepted")
	}
	improper := next
	improper.ReleaseSequence++
	if err := validateNativeForwardEvidence(old.Manifest, improper, raw, files); err == nil {
		t.Fatal("jumped sequence accepted")
	}
	canonical := evidencePath(binaryHash(old.Manifest), binaryHash(next))
	documents := map[string][]byte{canonical: raw}
	archive, err := archiveForwardProofAsTestFixture(t, next, files, documents)
	if err != nil {
		t.Fatalf("archive proof discarded: %v", err)
	}
	if err := CheckUpgradeRelation(old.Manifest, archive); err != nil {
		t.Fatalf("exact installed predecessor cannot use archive proof: %v", err)
	}
	if err := CheckUpgradeRelation(oldOther, archive); err == nil {
		t.Fatal("install with other predecessor helper was accepted")
	}
	for _, run := range []func(ControllerHost) (Outcome, error){
		func(h ControllerHost) (Outcome, error) {
			return Preflight(context.Background(), h, "install", InstallRequest{Bundle: archive})
		},
		func(h ControllerHost) (Outcome, error) {
			return Install(context.Background(), h, InstallRequest{Bundle: archive})
		},
	} {
		out, err := run(nil)
		if err == nil || out.Code != "native_forward_requires_upgrade" || out.Status != "refused" {
			t.Fatalf("forward-only package offered a fresh installation: %+v %v", out, err)
		}
	}
	files["compatibility/extra.log"] = FileRecord{Path: "compatibility/extra.log", Size: 1, SHA256: digest([]byte("X")), Mode: 0644}
	if _, err := archiveForwardProofAsTestFixture(t, next, files, documents); err == nil {
		t.Fatal("orphan archive trace accepted")
	}

}

func forwardEvidenceFixture(old, next Manifest, oldManifest, suiteTree string) ([]byte, map[string]FileRecord, error) {
	ident := func(m Manifest) map[string]any {
		var helper string
		for _, f := range m.Files {
			if f.Path == "happy-native" {
				helper = f.SHA256
			}
		}
		return map[string]any{"sourceCommit": m.SourceCommit, "sourceTree": m.SourceTree, "binarySHA256": binaryHash(m),
			"helperSHA256": helper, "cliProfile": m.CLIProfile}
	}
	files := map[string]FileRecord{}
	var cases []CompatibilityCase
	for _, name := range []string{"old-state-reopen", "candidate-state-reopen", "operator-config-and-user-files-preserved", "unresolved-jobs-refuse", "mount-identity-refuse", "pre-start-recover-old", "after-run-deny-old-selection"} {
		trace := []byte("owned synthetic test trace " + name)
		sum := digest(trace)
		path := tracePath(sum)
		files[path] = FileRecord{Path: path, SHA256: sum, Size: int64(len(trace)), Mode: 0644}
		cases = append(cases, CompatibilityCase{Name: name, Result: "pass", TraceSHA256: sum})
	}
	payload := map[string]any{"format": "happy-native-forward-evidence-v2", "old": ident(old), "candidate": ident(next), "oldManifestSHA256": oldManifest,
		"oldReleaseId": old.ReleaseID, "candidateReleaseId": next.ReleaseID, "os": "linux", "arch": next.Arch, "fixtureSuite": "native-forward-v2",
		"fixtureSourceTree": suiteTree, "executionKind": "actual-binaries", "execution": ExecutionRecord{Runner: "parser-fixture-not-real", OS: "linux", Kernel: "fixture", Arch: next.Arch},
		"cases": cases, "verdict": "pass"}
	raw, err := json.Marshal(payload)
	path := evidencePath(binaryHash(old), binaryHash(next))
	files[path] = FileRecord{Path: path, SHA256: digest(raw), Size: int64(len(raw)), Mode: 0644}
	return raw, files, err
}

// The actual file descriptor is a synthetic V1 fixture, not a V2 package.
// Replace only the sealed metadata for isolated authorizer tests; a full archive
// test must separately exercise VerifyBundle with real V2 provenance.
func archiveForwardProofAsTestFixture(t *testing.T, next Manifest, files map[string]FileRecord, raw map[string][]byte) (*VerifiedBundle, error) {
	t.Helper()
	archived, err := verifyNativeForwardArchive(next, files, raw)
	if err != nil {
		return nil, err
	}
	b, _ := fixtureBundle(t, next.Arch)
	v, err := verifyBytes(t, b, hashBytes(b))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	v.Manifest, v.metadataSHA256, v.forwardEvidence = next, digest(encoded), archived
	return v, nil
}
