package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

type independentAutoMutatingWriter struct{ calls int }

func (w *independentAutoMutatingWriter) Save(s diskState) error {
	w.calls++
	s.Runtime["original"] = "writer-mutated"
	s.AutoDNS.Header[0] = 'x'
	return errors.New("owned writer failure")
}
func TestIndependentAutoWriterCannotRewriteOldLiveState(t *testing.T) {
	g, _ := autoFormalGateway(t)
	g.state.Schema = 36
	g.state.AutoDNS = autoFixtureDomain(t)
	g.state.Runtime = map[string]string{"original": "preserve"}
	before, e := json.Marshal(g.state.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	candidate := autoFixtureDomain(t)
	candidate.Header = autoFixtureMeta(t, "header", autoDNSHeader{2, 0, autoFixtureClock}, 4096)
	input, _ := json.Marshal(candidate)
	w := &independentAutoMutatingWriter{}
	g.writer = w
	u, e := g.commitAutoReplacementLocked(candidate)
	if e == nil || u == nil || w.calls != 1 || !g.state.WriteBlocked {
		t.Fatal("failure not fenced once", e)
	}
	after, _ := json.Marshal(g.state.AutoDNS)
	old, _ := json.Marshal(u.old)
	inputAfter, _ := json.Marshal(candidate)
	if !bytes.Equal(before, after) || !bytes.Equal(before, old) || !bytes.Equal(input, inputAfter) || g.state.Runtime["original"] != "preserve" {
		t.Fatal("writer argument mutation aliased old live/uncertainty/caller data")
	}
}
