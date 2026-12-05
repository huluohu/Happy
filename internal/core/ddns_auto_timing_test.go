package core

import (
	"encoding/json"
	"testing"
	"time"
)

// A bounded single-sample diagnostic, not a performance SLA or benchmark gate.
func TestAutoDNSStorageNonRaceSingleSample(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, p, _, r := autoPopulated(t, g, true)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	started := time.Now()
	if e := g.writer.Save(s); e != nil {
		t.Fatal(e)
	}
	t.Logf("sample=actual_save elapsed=%s", time.Since(started))
	started = time.Now()
	loaded, e := load(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("sample=actual_load elapsed=%s", time.Since(started))
	started = time.Now()
	cloned, e := cloneAutoStateChecked(loaded)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("sample=checked_clone elapsed=%s", time.Since(started))
	raw, e := json.Marshal(cloned)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("actual_envelope_bytes=%d", len(raw))
	g.state = cloned
	next := autoTerminalCandidate(t, a, p, r)
	started = time.Now()
	if _, e := g.commitAutoReplacementLocked(next); e != nil {
		t.Fatal(e)
	}
	t.Logf("sample=actual_terminal_commit elapsed=%s", time.Since(started))
}
