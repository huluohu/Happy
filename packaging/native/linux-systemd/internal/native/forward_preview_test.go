package native

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestForwardPreviewDistinguishesOldObservationFromCandidateAdmission(t *testing.T) {
	old, wire := restartProfileFixture()
	wire.Result.Inspection = enrolledInspection(0)
	wire.Result.Inspection.Source.Schema = 36
	wire.Result.Inspection.Candidate = wire.Result.Inspection.Source
	next, _ := restartProfileFixture()
	next.Manifest.SourceCommit = strings.Repeat("d", 40)
	next.Manifest.SourceTree = strings.Repeat("e", 40)
	next.Manifest.ReleaseID = "candidate-v2-" + next.Manifest.SourceCommit
	next.Manifest.Files[0].SHA256 = strings.Repeat("f", 64)
	raw, err := json.Marshal(next.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	next = manifestRelease(next.Manifest, digest(raw), "")
	next.Directory = ProductionPaths().Releases + "/" + next.ID + "-" + next.BinarySHA256[:16]
	if err := validateRelease(next); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseReleaseInspection(old, raw)
	if err != nil {
		t.Fatal(err)
	}
	if AdmitReleaseInspection(next, report, RestartAdmission) == nil {
		t.Fatal("old descriptor output authorized the other executable to start")
	}
	h, _ := transitionFixture(t)
	observer := &unqualifiedSchemaHost{transitionHost: h, result: report}
	if err := requireUpgradeSchemaObservation(context.Background(), observer, old, next, goodOwner()); err != nil {
		t.Fatalf("old authenticated schema 36 should pass the candidate's declared-schema precheck: %v", err)
	}
	if observer.calls != 1 {
		t.Fatalf("pre-stop inspected %d executables; want only the installed descriptor", observer.calls)
	}
}
