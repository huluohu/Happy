package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"strings"
)

type forwardV2Artifact struct {
	BinarySHA256 string `json:"binarySHA256"`
	CLIProfile   string `json:"cliProfile"`
	HelperSHA256 string `json:"helperSHA256"`
	SourceCommit string `json:"sourceCommit"`
	SourceTree   string `json:"sourceTree"`
}

type forwardV2Evidence struct {
	Arch               string              `json:"arch"`
	Candidate          forwardV2Artifact   `json:"candidate"`
	CandidateReleaseID string              `json:"candidateReleaseId"`
	Cases              []CompatibilityCase `json:"cases"`
	Execution          ExecutionRecord     `json:"execution"`
	ExecutionKind      string              `json:"executionKind"`
	FixtureSourceTree  string              `json:"fixtureSourceTree"`
	FixtureSuite       string              `json:"fixtureSuite"`
	Format             string              `json:"format"`
	Old                forwardV2Artifact   `json:"old"`
	OldManifestSHA256  string              `json:"oldManifestSHA256"`
	OldReleaseID       string              `json:"oldReleaseId"`
	OS                 string              `json:"os"`
	Verdict            string              `json:"verdict"`
}

var forwardV2Cases = [...]string{
	"old-state-reopen", "candidate-state-reopen",
	"operator-config-and-user-files-preserved", "unresolved-jobs-refuse",
	"mount-identity-refuse", "pre-start-recover-old", "after-run-deny-old-selection",
}

func forwardV2Identity(m Manifest) forwardV2Artifact {
	a := forwardV2Artifact{BinarySHA256: binaryHash(m), CLIProfile: m.CLIProfile, SourceCommit: m.SourceCommit, SourceTree: m.SourceTree}
	for _, file := range m.Files {
		if file.Path == "happy-native" {
			a.HelperSHA256 = file.SHA256
		}
	}
	return a
}

// Check archived evidence against the candidate independently of which release
// happens to be installed. No record validation proves a test was executed.
func readNativeForwardEvidence(next Manifest, raw []byte, files map[string]FileRecord) (forwardV2Evidence, error) {
	var doc forwardV2Evidence
	bad := errors.New("invalid_native_forward_evidence")
	if validateManifest(next) != nil || next.Format != restartForwardManifestV2 ||
		decodeClosed(raw, maxEvidenceBytes, &doc) != nil {
		return doc, bad
	}
	b, e := json.Marshal(doc)
	if e != nil || !bytes.Equal(b, raw) {
		return doc, bad
	}
	pred := next.UpgradeFrom[0]
	sha := digest(raw)
	member := evidencePath(doc.Old.BinarySHA256, doc.Candidate.BinarySHA256)
	f, ok := files[member]
	if doc.Format != "happy-native-forward-evidence-v2" || doc.Candidate != forwardV2Identity(next) ||
		doc.CandidateReleaseID != next.ReleaseID || doc.OldReleaseID != pred.ReleaseID ||
		doc.Old.BinarySHA256 != pred.BinarySHA256 || doc.Old.CLIProfile != restartCLIV2 ||
		doc.Old.BinarySHA256 == doc.Candidate.BinarySHA256 ||
		!gitPattern.MatchString(doc.Old.SourceCommit) || !gitPattern.MatchString(doc.Old.SourceTree) ||
		!hashPattern.MatchString(doc.Old.HelperSHA256) || !hashPattern.MatchString(doc.OldManifestSHA256) ||
		doc.OS != "linux" || doc.Arch != next.Arch || doc.Execution.OS != doc.OS || doc.Execution.Arch != doc.Arch ||
		!recordString(doc.Execution.Runner) || !recordString(doc.Execution.Kernel) ||
		doc.ExecutionKind != "actual-binaries" || doc.Verdict != "pass" || doc.FixtureSuite != "native-forward-v2" ||
		!gitPattern.MatchString(doc.FixtureSourceTree) || !ok || f.Path != member ||
		sha != pred.CompatibilityEvidenceSHA256 || f.SHA256 != sha || f.Size != int64(len(raw)) ||
		len(doc.Cases) != len(forwardV2Cases) {
		return doc, bad
	}
	expected := make(map[string]bool, len(forwardV2Cases))
	seenTrace := make(map[string]bool, len(forwardV2Cases))
	for _, name := range forwardV2Cases {
		expected[name] = true
	}
	for _, c := range doc.Cases {
		p := tracePath(c.TraceSHA256)
		trace, ok := files[p]
		if !expected[c.Name] || seenTrace[c.TraceSHA256] || c.Result != "pass" || !hashPattern.MatchString(c.TraceSHA256) ||
			!ok || trace.Path != p || trace.SHA256 != c.TraceSHA256 || trace.Size <= 0 {
			return doc, bad
		}
		delete(expected, c.Name)
		seenTrace[c.TraceSHA256] = true
	}
	return doc, nil
}

func validateNativeForwardEvidence(old, next Manifest, raw []byte, files map[string]FileRecord) error {
	doc, e := readNativeForwardEvidence(next, raw, files)
	if e != nil {
		return e
	}
	return checkNativeForwardPredecessor(old, next, doc)
}

func checkNativeForwardPredecessor(old, next Manifest, doc forwardV2Evidence) error {
	if validateManifest(old) != nil || validateManifest(next) != nil || next.Format != restartForwardManifestV2 ||
		old.AdapterABI != 2 || old.CLIProfile != restartCLIV2 ||
		old.Arch != next.Arch || old.OS != next.OS || old.ReleaseSequence+1 != next.ReleaseSequence {
		return errors.New("native_forward_predecessor_mismatch")
	}
	proof, err := json.Marshal(doc)
	ref := next.UpgradeFrom[0]
	if err != nil || digest(proof) != ref.CompatibilityEvidenceSHA256 || doc.Candidate != forwardV2Identity(next) ||
		doc.CandidateReleaseID != next.ReleaseID || doc.OldReleaseID != ref.ReleaseID || doc.Old.BinarySHA256 != ref.BinarySHA256 {
		return errors.New("native_forward_proof_changed")
	}
	b, e := json.Marshal(old)
	// HTTP ABI2 manifests are parsed and stored in this canonical encoding.
	if e != nil || digest(b) != doc.OldManifestSHA256 || old.ReleaseID != doc.OldReleaseID || forwardV2Identity(old) != doc.Old {
		return errors.New("native_forward_predecessor_mismatch")
	}
	return nil
}

func verifyNativeForwardArchive(next Manifest, files map[string]FileRecord, raw map[string][]byte) (*forwardV2Evidence, error) {
	if validateManifest(next) != nil || next.Format != restartForwardManifestV2 || len(raw) != 1 {
		return nil, errors.New("invalid_native_forward_archive")
	}
	document := evidencePath(next.UpgradeFrom[0].BinarySHA256, binaryHash(next))
	doc, err := readNativeForwardEvidence(next, raw[document], files)
	if err != nil {
		return nil, err
	}
	used := map[string]bool{document: true}
	for _, c := range doc.Cases {
		used[tracePath(c.TraceSHA256)] = true
	}
	for path := range files {
		if strings.HasPrefix(path, "compatibility/") && !used[path] {
			return nil, errors.New("native_forward_unreferenced_member")
		}
	}
	return &doc, nil
}

// Release directories are opened through fixed, owned filesystem custody.
// Their exact receipt identity has already been checked by VerifyRelease;
// reread the canonical evidence member and compare it to those byte identities.
func installedForwardEvidence(fs fsAccess, next Release) (*forwardV2Evidence, error) {
	if err := fs.Check(); err != nil {
		return nil, err
	}
	if validateRelease(next) != nil || next.Manifest.Format != restartForwardManifestV2 {
		return nil, errors.New("native_forward_recovery_candidate_unqualified")
	}
	ref := next.Manifest.UpgradeFrom[0]
	member := evidencePath(ref.BinarySHA256, next.BinarySHA256)
	raw, err := readBounded(fs, path.Join(next.Directory, member), maxEvidenceBytes)
	if err != nil {
		return nil, err
	}
	files := make(map[string]FileRecord, len(next.Manifest.Files))
	for _, f := range next.Manifest.Files {
		files[f.Path] = f
	}
	return verifyNativeForwardArchive(next.Manifest, files, map[string][]byte{member: raw})
}

func (v *ownedReader) installedForwardEvidence(next Release) (*forwardV2Evidence, error) {
	return installedForwardEvidence(v.fs, next)
}

func (c *ownedCustody) installedForwardEvidence(next Release) (*forwardV2Evidence, error) {
	if err := c.guard(); err != nil {
		return nil, err
	}
	return installedForwardEvidence(c.fs, next)
}

// No restore authority is inferred merely from a manifest version or backup.
// Prove the transaction's exact old and new staged releases, manager unit,
// and previously verified predecessor review, independently on each entry.
func verifyForwardRecoveryRelation(v OwnedReader, tx Transaction, old Release) error {
	if tx.CandidateMayHaveRun {
		return errors.New("native_forward_recovery_unqualified")
	}
	return verifyPendingForwardRelation(v, tx, old)
}

func verifyPendingForwardRelation(v OwnedReader, tx Transaction, old Release) error {
	if tx.Operation != "upgrade" || releaseIdentity(old) != tx.OldRelease {
		return errors.New("native_forward_recovery_unqualified")
	}
	next, err := v.VerifyRelease(tx.NewRelease)
	if err != nil {
		return err
	}
	if releaseIdentity(next) != tx.NewRelease || next.Manifest.Format != restartForwardManifestV2 {
		return errors.New("native_forward_recovery_candidate_unqualified")
	}
	unit, err := RenderUnit(next, tx.Owner)
	if err != nil || digest(unit) != tx.NewUnitSHA256 {
		return errors.New("native_forward_recovery_new_unit_mismatch")
	}
	reader, ok := v.(interface {
		installedForwardEvidence(Release) (*forwardV2Evidence, error)
	})
	if !ok {
		return errors.New("native_forward_recovery_proof_unavailable")
	}
	proof, err := reader.installedForwardEvidence(next)
	if err != nil || proof == nil {
		return errors.New("native_forward_recovery_proof_unavailable")
	}
	return checkNativeForwardPredecessor(old.Manifest, next.Manifest, *proof)
}
