package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestTCPResourcePolicyReservedStopRetainsExactFields(t *testing.T) {
	for _, tc := range []struct {
		name      string
		max, idle int
		omit      bool
	}{{"custom", 2, 3, false}, {"explicit-default", 64, 60, true}} {
		t.Run(tc.name, func(t *testing.T) {
			g := openTest(t)
			s := spec(t)
			s.Kind = "tcp"
			s.TCPMaxConnections = tc.max
			s.TCPIdleSeconds = tc.idle
			capacityStopFillSnapshots(t, g, owner, s, 128)
			original := copySpec(g.state.Services[0])
			history, _ := json.Marshal(g.state.Snapshots)
			beforeVersion := g.state.Version
			invalid := copySpec(original)
			invalid.Enabled = false
			invalid.TCPIdleSeconds++
			_, err := g.Preview(owner, invalid)
			code(t, err, "tcp_policy_change_requires_stop")
			draft := copySpec(original)
			draft.Enabled = false
			if tc.omit {
				draft.TCPMaxConnections = 0
				draft.TCPIdleSeconds = 0
			}
			plan, err := g.Preview(owner, draft)
			if err != nil {
				t.Fatal(err)
			}
			want := copySpec(original)
			want.Enabled = false
			if !reflect.DeepEqual(plan.After, want) {
				t.Fatal("preview lost exact policy")
			}
			job, err := g.Execute(owner, plan.ID, "policy-reserved-stop")
			if err != nil || job.Status != "succeeded" {
				t.Fatal(job, err)
			}
			if len(g.state.Snapshots) != 129 || g.state.Version != beforeVersion+1 || g.state.AppliedVersion != g.state.Version || g.state.Keys[owner.Actor+":policy-reserved-stop"] != job.ID {
				t.Fatal("incorrect reserved transaction")
			}
			if !reflect.DeepEqual(g.state.Services[0], want) || !reflect.DeepEqual(g.state.Snapshots[128].Services[0], original) || g.state.Snapshots[128].Version != beforeVersion {
				t.Fatal("reserved image changed exact fields")
			}
			retained, _ := json.Marshal(g.state.Snapshots[:128])
			if !bytes.Equal(retained, history) {
				t.Fatal("old history changed")
			}
			if !configurationHistoryValid(g.state) {
				t.Fatal("invalid reserved history")
			}
			capacityStopAssertClosed(t, s.Listen)
			path := g.path
			g.Close()
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if !configurationHistoryValid(reopened.state) || !reflect.DeepEqual(reopened.state.Services[0], want) || len(reopened.state.Snapshots) != 129 || reopened.state.Version != beforeVersion+1 || reopened.state.Keys[owner.Actor+":policy-reserved-stop"] != job.ID {
				t.Fatal("reserved stop not durable")
			}
			saved, _ := json.Marshal(reopened.state.Snapshots[:128])
			if !bytes.Equal(saved, history) {
				t.Fatal("reopen changed old history")
			}
		})
	}
}
