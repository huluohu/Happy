package autoddnsmodel

import (
	"strings"
	"testing"
	"time"
)

func TestPreparedUnionOverlapAndAliases(t *testing.T) {
	clock := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	f := Fence{Target: strings.Repeat("a", 64), RunID: strings.Repeat("b", 48), Actor: "owner", IntentDigest: strings.Repeat("c", 64), RunSeq: 2, State: "unknown"}
	a := Accounting{RunSeq: 2, Runs: 2, Writes: 1, RunBudget: 3, WriteBudget: 3, LastPreparedSeq: 2, LastDue: clock, LastClock: clock, Fences: []Fence{f}}
	// Same latest run is one write, not twice counted.
	if _, e := a.Recover(); e != nil {
		t.Fatal("overlapping watermark double counted", e)
	}
	a.Fences = nil
	if _, e := a.Recover(); e != nil {
		t.Fatal("settled latest run absent from retained set rejected", e)
	}
	a.Writes = 2
	a.Fences = []Fence{f}
	g := f
	g.RunSeq = 1
	g.Target = strings.Repeat("d", 64)
	g.RunID = strings.Repeat("e", 48)
	a.Fences = append(a.Fences, g)
	if _, e := a.Recover(); e != nil {
		t.Fatal("two distinct writes with latest retained rejected", e)
	}
	for _, which := range []string{"target", "id", "sequence"} {
		t.Run(which, func(t *testing.T) {
			b := cloneAccounting(a)
			switch which {
			case "target":
				b.Fences[1].Target = f.Target
			case "id":
				b.Fences[1].RunID = f.RunID
			case "sequence":
				b.Fences[1].RunSeq = f.RunSeq
			}
			if _, e := b.Recover(); e == nil {
				t.Fatal("alias accepted as distinct retained evidence")
			}
		})
	}
}
