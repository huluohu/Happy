package core

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryInspectionRecognizesSchema12WithoutWriting(t *testing.T) {
	book := fixtureIdentity(t)
	s := diskState{State: State{Schema: 12, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}, Identity: &book}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	dir, backup := inspectionFixture(t, raw, raw)
	report, err := InspectLocalRecovery(dir, backup)
	if err != nil || report.Source.Format != "enrolled" || report.Candidate.Format != "enrolled" || report.Source.Schema != 12 || report.ApplyAvailable || report.GrantIssued {
		t.Fatalf("schema12 inspection: %+v, %v", report, err)
	}
	for _, p := range []string{filepath.Join(dir, "state.json"), backup} {
		after, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(raw, after) {
			t.Fatal("read-only inspection changed state", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("inspection created runtime/recovery artifacts", err)
	}
}

func TestRecoveryInspectionSchema12PoolCurrentAndHistory(t *testing.T) {
	for _, historyOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "history-only"}[historyOnly], func(t *testing.T) {
			book := fixtureIdentity(t)
			pool := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`)
			s := diskState{State: State{Schema: 12, Services: []Spec{pool}, Jobs: []Job{{Status: "unknown"}}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}, Identity: &book}
			if historyOnly {
				s.Snapshots = []ConfigSnapshot{{Services: []Spec{pool}}}
				s.Services[0].BackendPool = nil
			}
			raw, e := json.Marshal(s)
			if e != nil {
				t.Fatal(e)
			}
			dir, backup := inspectionFixture(t, raw, raw)
			r, e := InspectLocalRecovery(dir, backup)
			if e != nil {
				t.Fatal(e)
			}
			for _, v := range []StateInspection{r.Source, r.Candidate} {
				if v.Format != "enrolled" || v.Schema != 12 || v.Services != 1 || v.UnresolvedJobs != 1 {
					t.Fatal("lost pool inspection", v)
				}
			}
			if r.ApplyAvailable || r.GrantIssued {
				t.Fatal("read granted authority", r)
			}
			for _, p := range []string{filepath.Join(dir, "state.json"), backup} {
				after, e := os.ReadFile(p)
				if e != nil || !bytes.Equal(raw, after) {
					t.Fatal("modified inspected state", e)
				}
			}
			entries, e := os.ReadDir(dir)
			if e != nil || len(entries) != 1 {
				t.Fatal("created artifact", e)
			}
		})
	}
}
