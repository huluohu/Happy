package core

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestAutoDNSRecoveryActualOpenTwice(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, _, known, prepared := autoPopulated(t, g, true)
	g.mu.Lock()
	_, e := g.commitAutoReplacementLocked(a)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	first, e := Open(path)
	if e != nil {
		t.Fatal("first real Open", e)
	}
	defer first.Close()
	v, e := decodeAutoDomain(first.state.AutoDNS)
	if e != nil || len(v.active) != 0 || len(v.unknown) != 1 || len(v.known) != 1 {
		t.Fatal("actual Open did not recover inert prepared", e)
	}
	if v.unknown[prepared.ID].Code != "interrupted" || v.known[known.ID].Status != "succeeded" || v.header.Version != 2 {
		t.Fatal("recovery fabricated or lost evidence")
	}
	if len(first.forwards) != 0 {
		t.Fatal("inert fixture unexpectedly installed forwarding")
	}
	once, _ := json.Marshal(first.state.AutoDNS)
	first.Close()
	second, e := Open(path)
	if e != nil {
		t.Fatal("second real Open", e)
	}
	defer second.Close()
	twice, _ := json.Marshal(second.state.AutoDNS)
	if !bytes.Equal(once, twice) {
		t.Fatal("second Open rewrote recovered private evidence")
	}
}
func TestAutoDNSRecoveryActualWriterACKBoundaries(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g, path := autoFormalGateway(t)
			a, _, known, prepared := autoPopulated(t, g, true)
			g.mu.Lock()
			_, e := g.commitAutoReplacementLocked(a)
			g.mu.Unlock()
			if e != nil {
				t.Fatal(e)
			}
			source, e := cloneAutoStateChecked(g.state)
			if e != nil {
				t.Fatal(e)
			}
			g.Close()
			original, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			writer := &autoFailWriter{base: fileStateWriter{path}, after: after}
			at, _ := time.Parse(time.RFC3339Nano, "2026-11-18T01:00:00.000000000Z")
			out, e := recoverAutoDNSForOpen(source, at, writer)
			if e == nil || writer.calls != 1 {
				t.Fatal("missing bounded recovery Save/ACK rejection", e, writer.calls)
			}
			old, _ := decodeAutoDomain(out.AutoDNS)
			if old.header.Version != 1 || len(old.active) != 1 || old.known[known.ID].Status != "succeeded" {
				t.Fatal("failed recovery published candidate")
			}
			current, e := load(path)
			if e != nil {
				t.Fatal(e)
			}
			view, e := decodeAutoDomain(current.AutoDNS)
			if e != nil {
				t.Fatal(e)
			}
			if after {
				if len(view.unknown) != 1 || view.unknown[prepared.ID].Code != "interrupted" || len(view.active) != 0 {
					t.Fatal("ACKloss disk truth not recovered")
				}
				probe := &autoCountWriter{base: fileStateWriter{path}}
				again, e := recoverAutoDNSForOpen(current, at.Add(time.Hour), probe)
				b1, _ := json.Marshal(current.AutoDNS)
				b2, _ := json.Marshal(again.AutoDNS)
				if e != nil || probe.calls != 0 || !bytes.Equal(b1, b2) {
					t.Fatal("known recovery replayed Save", e)
				}
			} else {
				raw, _ := os.ReadFile(path)
				if !bytes.Equal(raw, original) || len(view.active) != 1 {
					t.Fatal("before-write failure changed disk")
				}
			}
		})
	}
}
