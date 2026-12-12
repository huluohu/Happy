package native

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestUpgradeCandidateReadSetRefusesBeforeWrites(t *testing.T) {
	ctx := context.Background()
	h, previous := transitionFixture(t)
	next := nextBundle(t, previous.Manifest)
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
		t.Fatalf("fixture start: %+v %v", out, err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(next.Archive, 0, next.ArchiveSize))
	if err != nil {
		t.Fatal(err)
	}
	members := unpack(t, raw)
	manifest := next.Manifest
	manifest.StateReadSchemas = current18Schemas
	manifest.StateWriteCeiling = 18
	changed := false
	for i := range members {
		if members[i].h.Name == "manifest.json" {
			members[i].b = mustJSON(manifest)
			members[i].h.Size = int64(len(members[i].b))
			changed = true
		}
	}
	if !changed {
		t.Fatal("manifest not found")
	}
	repacked := pack(t, members)
	narrower, err := verifyBytes(t, repacked, digest(repacked))
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckUpgradeRelation(previous.Manifest, narrower); err != nil {
		t.Fatal(err)
	}
	report := enrolledInspection(0)
	report.Source.Schema = 19
	report.Candidate = report.Source
	a := &unqualifiedSchemaHost{transitionHost: h, result: report}
	h.actions, h.events, h.fs.events = nil, nil, nil
	for _, candidate := range []*VerifiedBundle{previous, next} {
		if got, err := Preflight(ctx, a, "upgrade", InstallRequest{Bundle: candidate}); err != nil || got.Status != "preflight_passed" {
			t.Fatalf("positive preflight refused: %+v %v", got, err)
		}
	}
	for _, run := range []func() (Outcome, error){
		func() (Outcome, error) { return Preflight(ctx, a, "upgrade", InstallRequest{Bundle: narrower}) },
		func() (Outcome, error) { return Upgrade(ctx, a, narrower) },
	} {
		h.fs.events = nil
		pid, calls := h.snap.Unit.MainPID, a.calls
		got, err := run()
		if !errors.Is(err, errNativeStateSchemaUnqualified) || got.Code != "native_state_schema_unqualified" ||
			got.Status != "refused" || got.TransactionID != "" || a.calls != calls+1 ||
			len(h.actions) != 0 || h.snap.Unit.MainPID != pid || h.snap.Unit.UnitFileState != "enabled" {
			t.Fatalf("candidate schema not refused at read-only preflight: %+v %v; actions=%v events=%v", got, err, h.actions, h.fs.events)
		}
		for _, event := range h.fs.events {
			for _, prefix := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
				if strings.HasPrefix(event, prefix) {
					t.Fatalf("unqualified candidate triggered mutation: %s", event)
				}
			}
		}
	}
}
