package core

import (
	"bytes"
	"happy.local/happy/internal/jsonbound"
	"os"
	"path/filepath"
	"unicode/utf8"
)

// This projection carries no private identity, raw digest, approval or proof.
// Parsing a state file never proves who created it or authorizes its restoration.
type StateInspection struct {
	Format          string `json:"format"`
	Schema          int    `json:"schema,omitempty"`
	Services        int    `json:"services"`
	EnabledServices int    `json:"enabledServices"`
	UnresolvedJobs  int    `json:"unresolvedJobs"`
}
type RecoveryInspection struct {
	Mode           string          `json:"mode"`
	Source         StateInspection `json:"source"`
	Candidate      StateInspection `json:"candidate"`
	EnrolledFence  bool            `json:"enrolledFence"`
	PendingJournal bool            `json:"pendingJournal"`
	Disposition    string          `json:"disposition"`
	Blockers       []string        `json:"blockers"`
	GrantIssued    bool            `json:"grantIssued"`
	ApplyAvailable bool            `json:"applyAvailable"`
}

var recoveryInspectionBudget = make(chan struct{}, 1)

func inspectRecoveryState(raw []byte) StateInspection {
	if raw == nil {
		return StateInspection{Format: "missing"}
	}
	invalid := StateInspection{Format: "invalid"}
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid
	}
	s, e := localDecodeState(raw)
	if e != nil || (enrolledStateSchema(s.Schema)) && s.Identity == nil || !enrolledStateSchema(s.Schema) && s.Identity != nil || len(s.Jobs) > 10000 || len(s.Audit) > 20000 || len(s.Keys) > 10000 {
		return invalid
	}
	for _, snapshot := range s.Snapshots {
		if validateServices(snapshot.Services) != nil {
			return invalid
		}
	}
	out := StateInspection{Schema: s.Schema, Services: len(s.Services)}
	switch {
	case s.Schema == 1:
		out.Format = "schema1"
	case s.Schema == 2:
		out.Format = "schema2"
	case enrolledStateSchema(s.Schema):
		out.Format = "enrolled"
	default:
		return invalid
	}
	for _, svc := range s.Services {
		if svc.Enabled {
			out.EnabledServices++
		}
	}
	for _, job := range s.Jobs {
		if job.Status == "running" || job.Status == "unknown" {
			out.UnresolvedJobs++
		}
	}
	return out
}
func readRecoveryObservation(root *os.Root) ([][]byte, error) {
	specs := []struct {
		name  string
		limit int
	}{{"state.json", stateMaxBytes}, {"state.json.identity-required", 128}, {localJournalName, stateMaxBytes + 8192}}
	out := make([][]byte, 0, len(specs))
	for _, s := range specs {
		raw, e := localRead(root, s.name, s.limit)
		if e != nil {
			clearObservation(out)
			return nil, e
		}
		out = append(out, raw)
	}
	return out, nil
}
func clearObservation(values [][]byte) {
	for _, raw := range values {
		clear(raw)
	}
}

// InspectLocalRecovery is an OFFLINE READ ONLY operation. It never opens the
// ordinary gateway, takes a write lock, generates a credential or issues a grant.
func InspectLocalRecovery(directory, candidatePath string) (RecoveryInspection, error) {
	return inspectLocalRecovery(directory, candidatePath, readLocalPrivateInput)
}

// The exported API fixes the native private-file reader. The private dependency
// allows consistency tests to reproduce an intervening real filesystem write.
func inspectLocalRecovery(directory, candidatePath string, readCandidate func(string, int) ([]byte, error)) (RecoveryInspection, error) {
	return inspectRecovery(directory, candidatePath, readCandidate, false)
}

// NativeRestartInspection exposes only this reader's actual schema set and
// the existing safe projection. It is neither an upgrade nor a restore grant.
type NativeRestartInspection struct {
	ReadSchemas  []int              `json:"readSchemas"`
	WriteCeiling int                `json:"writeCeiling"`
	Inspection   RecoveryInspection `json:"inspection"`
}

func InspectNativeRestart(directory string) (NativeRestartInspection, error) {
	report, err := inspectRecovery(directory, filepath.Join(directory, "state.json"), readLocalPrivateInput, true)
	if err != nil {
		return NativeRestartInspection{}, err
	}
	out := NativeRestartInspection{WriteCeiling: autoDNSSchema, Inspection: report}
	for n := 1; n <= out.WriteCeiling; n++ {
		if supportedStateSchema(n) {
			out.ReadSchemas = append(out.ReadSchemas, n)
		}
	}
	return out, nil
}

func inspectRecovery(directory, candidatePath string, readCandidate func(string, int) ([]byte, error), nativeRestart bool) (RecoveryInspection, error) {
	failReport := func(code string) (RecoveryInspection, error) { return RecoveryInspection{}, fail(code) }
	select {
	case recoveryInspectionBudget <- struct{}{}:
		defer func() { <-recoveryInspectionBudget }()
	default:
		return failReport("recovery_inspection_busy")
	}
	if candidatePath == "" {
		return failReport("local_input_unavailable")
	}
	root, e := openLocalPrivateInputRoot(directory)
	if e != nil {
		return RecoveryInspection{}, e
	}
	defer root.Close()
	firstInfo, firstInfoErr := root.Lstat("state.json")
	first, e := readRecoveryObservation(root)
	if e != nil {
		return RecoveryInspection{}, e
	}
	defer clearObservation(first)
	sourceState, sourceErr := localDecodeState(first[0])
	var companionFirst fileCompanionObservation
	if sourceErr == nil {
		companionFirst, sourceErr = inspectFileCompanion(filepath.Join(directory, "state.json"), sourceState)
	}
	candidate, e := readCandidate(candidatePath, stateMaxBytes)
	if e != nil {
		return RecoveryInspection{}, e
	}
	defer clear(candidate)
	if nativeRestart && (sourceErr != nil || sourceState.WriteBlocked || sourceState.Identity == nil || !bytes.Equal(first[0], candidate) || string(first[1]) != identityMarker || first[2] != nil) {
		return failReport("native_restart_state_invalid")
	}
	second, e := readRecoveryObservation(root)
	if e != nil {
		return RecoveryInspection{}, e
	}
	defer clearObservation(second)
	if sourceErr == nil {
		companionSecond, ce := inspectFileCompanion(filepath.Join(directory, "state.json"), sourceState)
		if ce != nil || !sameFileCompanion(companionFirst, companionSecond) {
			return failReport("recovery_source_changed")
		}
	}
	lastInfo, lastInfoErr := root.Lstat("state.json")
	if (firstInfoErr == nil) != (lastInfoErr == nil) || firstInfoErr == nil && !os.SameFile(firstInfo, lastInfo) {
		return failReport("recovery_source_changed")
	}
	for i := range first {
		if !bytes.Equal(first[i], second[i]) || (first[i] == nil) != (second[i] == nil) {
			return failReport("recovery_source_changed")
		}
	}
	named, e := os.Lstat(root.Name())
	actual, se := root.Stat(".")
	if e != nil || se != nil || !os.SameFile(named, actual) || named.Mode()&os.ModeSymlink != 0 || named.Mode().Perm() != 0700 {
		return failReport("recovery_source_changed")
	}
	if e = localCheckAncestry(root.Name(), false); e != nil {
		return RecoveryInspection{}, e
	}
	report := RecoveryInspection{Mode: "read-only", Source: inspectRecoveryState(first[0]), Candidate: inspectRecoveryState(candidate), EnrolledFence: first[1] != nil, PendingJournal: first[2] != nil, Blockers: []string{"independent_authorization_required", "qualified_apply_unavailable"}}
	if sourceErr != nil {
		report.Source = StateInspection{Format: "invalid"}
	} else {
		report.Source, e = aggregateFileCompanion(report.Source, companionFirst)
		if e != nil {
			return RecoveryInspection{}, e
		}
	}
	if candidateState, ce := localDecodeState(candidate); ce == nil && candidateState.PrivateFiles != nil {
		candidateInfo, cErr := os.Lstat(candidatePath)
		sourceInfo, sErr := root.Stat("state.json")
		if sourceErr != nil || cErr != nil || sErr != nil || candidateInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(candidateInfo, sourceInfo) || !bytes.Equal(candidate, first[0]) {
			report.Candidate = StateInspection{Format: "invalid"}
		} else {
			report.Candidate = report.Source
		}
	}
	if report.Source.Format == "enrolled" {
		report.EnrolledFence = true
		if first[1] == nil {
			report.Blockers = append(report.Blockers, "enrolled_marker_missing")
		}
	}
	if first[1] != nil && string(first[1]) != identityMarker {
		report.Blockers = append(report.Blockers, "enrolled_marker_invalid")
	}
	if report.PendingJournal {
		report.Blockers = append(report.Blockers, "pending_transition")
	}
	if report.Source.UnresolvedJobs > 0 || report.Candidate.UnresolvedJobs > 0 {
		report.Blockers = append(report.Blockers, "unresolved_jobs")
	}
	if report.Candidate.Format == "enrolled" {
		report.Blockers = append(report.Blockers, "candidate_identity_not_authority")
	}
	switch {
	case report.Source.Format == "invalid" || report.Source.Format == "missing" || report.EnrolledFence && report.Source.Format != "enrolled":
		report.Disposition = "source_unverifiable"
		report.Blockers = append(report.Blockers, "source_identity_unverifiable")
	case report.Source.Schema == 1 || report.Candidate.Schema == 1:
		report.Disposition = "legacy_configuration_only"
	case report.Source.Format == "enrolled" || report.Candidate.Format == "enrolled":
		report.Disposition = "enrolled_backup_untrusted"
	default:
		report.Disposition = "configuration_candidate_only"
	}
	if report.Candidate.Format == "invalid" || report.Candidate.Format == "missing" {
		report.Blockers = append(report.Blockers, "candidate_invalid")
	}
	if nativeRestart && (report.Source.Format != "enrolled" || report.Source != report.Candidate) {
		return failReport("native_restart_state_invalid")
	}
	return report, nil
}
