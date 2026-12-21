package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

type ArtifactIdentity struct {
	SourceCommit string `json:"sourceCommit"`
	SourceTree   string `json:"sourceTree"`
	BinarySHA256 string `json:"binarySHA256"`
	CLIProfile   string `json:"cliProfile"`
}
type ExecutionRecord struct {
	Runner string `json:"runner"`
	OS     string `json:"os"`
	Kernel string `json:"kernel"`
	Arch   string `json:"arch"`
}
type CompatibilityCase struct {
	Name        string `json:"name"`
	Result      string `json:"result"`
	TraceSHA256 string `json:"traceSHA256"`
}

// CompatibilityEvidence is a trusted-build review record. Validating its bytes
// and references cannot prove the claimed execution happened. The private
// binding is populated only after actual archive/source bytes were hashed.
type CompatibilityEvidence struct {
	Format            string              `json:"format"`
	Old               ArtifactIdentity    `json:"old"`
	New               ArtifactIdentity    `json:"new"`
	OS                string              `json:"os"`
	Arch              string              `json:"arch"`
	FixtureSuite      string              `json:"fixtureSuite"`
	FixtureSourceTree string              `json:"fixtureSourceTree"`
	ExecutionKind     string              `json:"executionKind"`
	Execution         ExecutionRecord     `json:"execution"`
	Cases             []CompatibilityCase `json:"cases"`
	Verdict           string              `json:"verdict"`
	binding           *evidenceBinding
}
type evidenceBinding struct{ rawSHA256, metadataSHA256 string }

var compatibilityCases = []string{"enrolled-roundtrip", "retained-snapshots", "schema-rejection-13-15", "identity-marker-pending", "sidefiles-preserved", "feature-semantics", "cold-start-write", "restart-unresolved-history"}

func (e *CompatibilityEvidence) UnmarshalJSON(raw []byte) error {
	*e = CompatibilityEvidence{}
	type plain CompatibilityEvidence
	var v plain
	if err := decodeClosed(raw, maxEvidenceBytes, &v); err != nil {
		return err
	}
	if err := validateEvidenceShape(CompatibilityEvidence(v)); err != nil {
		return err
	}
	*e = CompatibilityEvidence(v)
	return nil
}
func evidencePath(oldHash, newHash string) string {
	return "compatibility/" + oldHash + "/" + newHash + ".json"
}
func tracePath(hash string) string { return "compatibility/traces/" + hash + ".log" }
func recordString(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}
func validateEvidenceShape(e CompatibilityEvidence) error {
	if e.Format != "happy-forward-evidence-v1" || e.OS != "linux" || (e.Arch != "amd64" && e.Arch != "arm64") || e.FixtureSuite != "native-forward-v1" || !gitPattern.MatchString(e.FixtureSourceTree) || e.ExecutionKind != "actual-binaries" || e.Verdict != "pass" {
		return errors.New("unsupported compatibility record")
	}
	for _, id := range []ArtifactIdentity{e.Old, e.New} {
		if !gitPattern.MatchString(id.SourceCommit) || !gitPattern.MatchString(id.SourceTree) || !hashPattern.MatchString(id.BinarySHA256) || id.CLIProfile != cliProfile {
			return errors.New("invalid compatibility artifact identity")
		}
	}
	if e.Execution.OS != "linux" || e.Execution.Arch != e.Arch || !recordString(e.Execution.Runner) || !recordString(e.Execution.Kernel) {
		return errors.New("missing or inconsistent Linux execution record")
	}
	if len(e.Cases) != len(compatibilityCases) {
		return errors.New("incomplete compatibility suite")
	}
	required := map[string]bool{}
	for _, n := range compatibilityCases {
		required[n] = true
	}
	for _, c := range e.Cases {
		if !required[c.Name] || c.Result != "pass" || !hashPattern.MatchString(c.TraceSHA256) {
			return errors.New("unknown, duplicate, failed or skipped compatibility case")
		}
		delete(required, c.Name)
	}
	return nil
}
func bindEvidence(raw []byte, files map[string]FileRecord) (CompatibilityEvidence, error) {
	var e CompatibilityEvidence
	if err := decodeClosed(raw, maxEvidenceBytes, &e); err != nil {
		return CompatibilityEvidence{}, err
	}
	if err := validateEvidenceShape(e); err != nil {
		return CompatibilityEvidence{}, err
	}
	canonical, err := json.Marshal(e)
	if err != nil {
		return CompatibilityEvidence{}, err
	}
	// V1 canonical encoding is compact UTF-8 encoding/json in declared schema
	// field order. Evidence hashes always cover the complete supplied bytes.
	if !bytes.Equal(canonical, raw) {
		return CompatibilityEvidence{}, errors.New("evidence is not canonical V1 JSON")
	}
	p := evidencePath(e.Old.BinarySHA256, e.New.BinarySHA256)
	f, ok := files[p]
	if !ok || f.SHA256 != digest(raw) || f.Size != int64(len(raw)) {
		return CompatibilityEvidence{}, errors.New("evidence bytes absent or mismatched")
	}
	for _, c := range e.Cases {
		f, ok := files[tracePath(c.TraceSHA256)]
		if !ok || f.SHA256 != c.TraceSHA256 {
			return CompatibilityEvidence{}, fmt.Errorf("missing or mismatched trace for %s", c.Name)
		}
	}
	e.binding = &evidenceBinding{rawSHA256: digest(raw), metadataSHA256: digest(canonical)}
	return e, nil
}
func artifactIdentity(m Manifest) ArtifactIdentity {
	return ArtifactIdentity{SourceCommit: m.SourceCommit, SourceTree: m.SourceTree, BinarySHA256: binaryHash(m), CLIProfile: m.CLIProfile}
}

// ValidateCompatibility binds the supplied old identity and next artifact to a
// byte-verified record. An unmarshaled metadata document alone is insufficient.
// The later controller must independently verify the installed old binary.
func ValidateCompatibility(old Manifest, next Manifest, e CompatibilityEvidence) error {
	if err := validateManifest(old); err != nil {
		return fmt.Errorf("old: %w", err)
	}
	if err := validateManifest(next); err != nil {
		return fmt.Errorf("next: %w", err)
	}
	if err := validateEvidenceShape(e); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if e.binding == nil || digest(raw) != e.binding.metadataSHA256 {
		return errors.New("compatibility artifacts not bound or metadata changed")
	}
	if e.Old != artifactIdentity(old) || e.New != artifactIdentity(next) || e.Arch != next.Arch || old.OS != next.OS || old.Arch != next.Arch || old.CLIProfile != next.CLIProfile {
		return errors.New("compatibility old/new identity mismatch")
	}
	return nil
}

// CheckUpgradeRelation authorizes only an exact no-op or an explicitly bound
// forward relationship. Schema equality is never upgrade permission.
func CheckUpgradeRelation(old Manifest, next *VerifiedBundle) error {
	if err := validateManifest(old); err != nil {
		return err
	}
	if err := next.ValidateIdentity(); err != nil {
		return err
	}
	if old.ReleaseID == next.Manifest.ReleaseID {
		if reflect.DeepEqual(old, next.Manifest) {
			return nil
		}
		return errors.New("release ID reused for different artifact")
	}
	if next.Manifest.Format == restartForwardManifestV2 {
		if next.forwardEvidence == nil {
			return errors.New("native_forward_proof_required")
		}
		return checkNativeForwardPredecessor(old, next.Manifest, *next.forwardEvidence)
	}
	if old.AdapterABI == 2 || next.Manifest.AdapterABI == 2 {
		return errors.New("native_restart_upgrade_unqualified")
	}
	if old.ReleaseSequence >= next.Manifest.ReleaseSequence {
		return errors.New("upgrade sequence must increase")
	}
	for _, u := range next.Manifest.UpgradeFrom {
		if u.ReleaseID != old.ReleaseID || u.BinarySHA256 != binaryHash(old) {
			continue
		}
		for _, e := range next.evidence {
			if e.binding != nil && e.binding.rawSHA256 == u.CompatibilityEvidenceSHA256 {
				return ValidateCompatibility(old, next.Manifest, e)
			}
		}
	}
	return errors.New("unknown or unbound upgrade relationship")
}
func validateBundledEvidence(m Manifest, files map[string]FileRecord, raw map[string][]byte) ([]CompatibilityEvidence, error) {
	used := map[string]bool{}
	result := make([]CompatibilityEvidence, 0, len(m.UpgradeFrom))
	for _, u := range m.UpgradeFrom {
		p := evidencePath(u.BinarySHA256, binaryHash(m))
		e, err := bindEvidence(raw[p], files)
		if err != nil {
			return nil, err
		}
		if e.binding.rawSHA256 != u.CompatibilityEvidenceSHA256 || e.New != artifactIdentity(m) || e.Old.BinarySHA256 != u.BinarySHA256 || e.Arch != m.Arch {
			return nil, errors.New("manifest/evidence relationship mismatch")
		}
		used[p] = true
		for _, c := range e.Cases {
			used[tracePath(c.TraceSHA256)] = true
		}
		result = append(result, e)
	}
	for p := range files {
		if strings.HasPrefix(p, "compatibility/") && !used[p] {
			return nil, fmt.Errorf("unreferenced compatibility member %s", p)
		}
	}
	return result, nil
}
