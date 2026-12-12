package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

// Exercise the real owner save, private reader and cold open, without invoking a provider.
func TestNativeRestartReaderPersistedOperatorFeatures(t *testing.T) {
	for _, schema := range []int{19, 36} {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			var g *Gateway
			if schema == 19 {
				flow, owner := fileInitializationGateway(t)
				if j := fileInitRun(t, flow, owner); j.Status != "succeeded" {
					t.Fatalf("folder initialization: %s", j.Status)
				}
				g = flow
			} else {
				flow, owner, provider := autoManualFixture(t)
				now, err := autoddnsmodel.ParseUTC(autoFixtureClock)
				if err != nil {
					t.Fatal(err)
				}
				flow.now = func() time.Time { return now }
				flow.autoDNSConsoleTestTimer = func(time.Duration, func()) *time.Timer {
					return time.AfterFunc(time.Hour, func() {})
				}
				review, err := flow.PrepareDDNSCheck(owner, "cloud-home")
				if err != nil {
					t.Fatal(err)
				}
				status, err := flow.EnableDDNSCheck(owner, review.ID, review.ID)
				if err != nil || status.State != "scheduled_read_only" {
					t.Fatalf("operator schedule: %+v %v", status, err)
				}
				if reads, writes := provider.counts(); reads != 0 || writes != 0 {
					t.Fatal("provider I/O")
				}
				g = flow
			}
			state := g.path
			g.Close()
			before, err := os.ReadFile(state)
			if err != nil {
				t.Fatal(err)
			}
			marker, err := os.ReadFile(state + ".identity-required")
			if err != nil {
				t.Fatal(err)
			}
			result, err := InspectNativeRestart(filepath.Dir(state))
			view := result.Inspection
			if err != nil || result.WriteCeiling != 36 || !slices.Equal(result.ReadSchemas, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36}) {
				t.Fatal("unexpected native restart profile", err)
			}
			if view.Source.Schema != schema || view.Source != view.Candidate || view.Source.Format != "enrolled" ||
				view.Mode != "read-only" || !view.EnrolledFence || view.PendingJournal || view.GrantIssued || view.ApplyAvailable {
				t.Fatalf("private checkpoint not inspected read-only: %+v %v", view, err)
			}
			after, err := os.ReadFile(state)
			markerAfter, markerErr := os.ReadFile(state + ".identity-required")
			if err != nil || markerErr != nil || !bytes.Equal(before, after) || !bytes.Equal(marker, markerAfter) {
				t.Fatal("inspection wrote to checkpoint")
			}
			// A different candidate with the same public projection must not pass.
			if _, err := inspectRecovery(filepath.Dir(state), state, func(string, int) ([]byte, error) {
				return append(bytes.Clone(before), ' '), nil
			}, true); err == nil {
				t.Fatal("read drift accepted")
			}
			cold, err := Open(state)
			if err != nil {
				t.Fatal(err)
			}
			defer cold.Close()
			if cold.state.Schema != schema || schema == 19 && cold.state.PrivateFiles == nil || schema == 36 && (cold.state.AutoDNS == nil || cold.autoDNSConsoleTimer != nil) {
				t.Fatal("same product failed to reopen its generated feature state")
			}
		})
	}
}

func TestNativeRestartReaderRefusesUnsafeSourceWithoutRepair(t *testing.T) {
	g, state := autoFormalGateway(t)
	g.Close()
	before, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(state + ".identity-required")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(before, &fields); err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct{ key, value string }{
		{"writeBlocked", "true"}, {"schema", "13"}, {"schema", "29"}, {"schema", "30"}, {"schema", "37"}, {"autoDNS", "null"},
	} {
		prev := fields[sample.key]
		fields[sample.key] = json.RawMessage(sample.value)
		bad, e := json.Marshal(fields)
		if e != nil {
			t.Fatal(e)
		}
		if prev != nil {
			fields[sample.key] = prev
		} else {
			delete(fields, sample.key)
		}
		if e = os.WriteFile(state, bad, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = InspectNativeRestart(filepath.Dir(state)); e == nil {
			t.Fatal("admitted", sample)
		}
		after, e := os.ReadFile(state)
		post, me := os.ReadFile(state + ".identity-required")
		if e != nil || me != nil || !bytes.Equal(after, bad) || !bytes.Equal(post, marker) {
			t.Fatal("changed invalid checkpoint")
		}
	}
}
