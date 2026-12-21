package native

import (
	"errors"
	"path"
)

var errUpgradeUnresolvedJobs = errors.New("upgrade_unresolved_jobs")
var errNativeStateSchemaUnqualified = errors.New("native_state_schema_unqualified")

// ParseInspection understands only the existing product's safe JSON projection.
// Invalid/missing product states may omit schema; those are never admissible and
// are deliberately rejected rather than filled with a guessed schema.
func ParseInspection(raw []byte) (Inspection, error) {
	var out Inspection
	if e := decodeClosed(raw, 16<<10, &out); e != nil {
		return Inspection{}, errors.New("inspection_output_invalid")
	}
	return out, nil
}
func AdmitInspection(r Inspection, mode Admission) error {
	return admitInspectionForSchemas(r, mode, current19Schemas)
}

func admitInspectionForSchemas(r Inspection, mode Admission, schemas []int) error {
	if mode != RestartAdmission && mode != UpgradeAdmission && mode != forwardUpgradeAdmission {
		return errors.New("admission_mode_invalid")
	}
	s := r.Source
	if r.Mode != "read-only" || s != r.Candidate || s.Format != "enrolled" || !r.EnrolledFence || r.PendingJournal || r.GrantIssued || r.ApplyAvailable || r.Disposition != "enrolled_backup_untrusted" {
		return errors.New("inspection_not_admissible")
	}
	valid := false
	for _, n := range schemas {
		if n >= 3 && s.Schema == n {
			valid = true
		}
	}
	if s.Schema > schemas[len(schemas)-1] {
		return errNativeStateSchemaUnqualified
	}
	if !valid || s.Services < 0 || s.EnabledServices < 0 || s.EnabledServices > s.Services || s.UnresolvedJobs < 0 || s.UnresolvedJobs > 10000 {
		return errors.New("inspection_state_invalid")
	}
	seen := map[string]bool{}
	for _, b := range r.Blockers {
		if seen[b] {
			return errors.New("inspection_duplicate_blocker")
		}
		seen[b] = true
		switch b {
		case "independent_authorization_required", "qualified_apply_unavailable", "candidate_identity_not_authority":
		case "unresolved_jobs":
			if s.UnresolvedJobs == 0 {
				return errors.New("inspection_jobs_mismatch")
			}
		default:
			return errors.New("inspection_blocked")
		}
	}
	for _, b := range []string{"independent_authorization_required", "qualified_apply_unavailable", "candidate_identity_not_authority"} {
		if !seen[b] {
			return errors.New("inspection_blocker_missing")
		}
	}
	if (s.UnresolvedJobs > 0) != seen["unresolved_jobs"] {
		return errors.New("inspection_jobs_mismatch")
	}
	if (mode == UpgradeAdmission || mode == forwardUpgradeAdmission) && s.UnresolvedJobs > 0 {
		return errUpgradeUnresolvedJobs
	}
	return nil
}

// AdmitReleaseInspection enforces the reader profile of the already verified
// release whose executable produced the observation. A different artifact's
// accepted schemas cannot authorize this release. Global projection checks
// remain an independent ceiling; this cannot add schema support by itself.
func AdmitReleaseInspection(release Release, report Inspection, mode Admission) error {
	if err := validateRelease(release); err != nil {
		return err
	}
	schemas := current19Schemas
	if release.Manifest.AdapterABI == 2 {
		allowed := mode == RestartAdmission ||
			(mode == forwardUpgradeAdmission && release.Manifest.CLIProfile == restartCLIV2)
		if !allowed || report.restartBinding == "" || report.restartBinding != restartBinding(release, report) {
			return errNativeStateSchemaUnqualified
		}
		schemas = restartSchemasV2
	} else if report.restartBinding != "" || mode == forwardUpgradeAdmission {
		return errNativeStateSchemaUnqualified
	}
	if err := admitInspectionForSchemas(report, mode, schemas); err != nil {
		return err
	}
	for _, schema := range release.Manifest.StateReadSchemas {
		if schema == report.Source.Schema {
			return nil
		}
	}
	return errNativeStateSchemaUnqualified
}

func inspectionArguments() []string {
	return []string{"-data", ProductionPaths().Data, "-recovery-inspect", path.Join(ProductionPaths().Data, "state.json")}
}
