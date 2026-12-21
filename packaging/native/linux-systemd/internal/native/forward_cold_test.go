package native

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestNativeForwardColdAdmissionRetainsArtifactAndNoUnresolvedJobs(t *testing.T) {
	mode := Admission("forward-upgrade")
	old, w := restartProfileFixture()
	w.Result.Inspection = enrolledInspection(0)
	w.Result.Inspection.Source.Schema = 36
	w.Result.Inspection.Candidate = w.Result.Inspection.Source
	mustBound := func() Inspection {
		t.Helper()
		raw, err := json.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		report, err := parseReleaseInspection(old, raw)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	report := mustBound()
	if err := AdmitReleaseInspection(old, report, mode); err != nil {
		t.Fatalf("authenticated stopped plain ABI2 report with no unresolved jobs refused: %v", err)
	}
	if AdmitReleaseInspection(old, report, UpgradeAdmission) == nil {
		t.Fatal("ordinary ABI2 upgrade path was implicitly enabled")
	}
	next := old
	next.ManifestSHA256 = digest([]byte("next archive"))
	if AdmitReleaseInspection(next, report, mode) == nil {
		t.Fatal("old authenticated inspection was accepted for another descriptor")
	}
	if AdmitReleaseInspection(old, w.Result.Inspection, mode) == nil {
		t.Fatal("unbound inspection accepted")
	}
	if AdmitReleaseInspection(testRelease(), enrolledInspection(0), mode) == nil {
		t.Fatal("legacy inspection can impersonate ABI2")
	}
	w.Result.Inspection = enrolledInspection(2)
	w.Result.Inspection.Source.Schema = 36
	w.Result.Inspection.Candidate = w.Result.Inspection.Source
	if err := AdmitReleaseInspection(old, mustBound(), mode); !errors.Is(err, errUpgradeUnresolvedJobs) {
		t.Fatalf("unresolved operations did not refuse cold admission: %v", err)
	}
}
