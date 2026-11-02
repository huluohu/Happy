package core

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func installOrderedDB(t *testing.T, g *Gateway, name string, family int, region string, priority int) Spec {
	t.Helper()
	p, e := g.PreviewIPDatabase(owner, name, "Synthetic", "Project authored", syntheticXDB(family, region))
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	s := p.After
	s.IPDBPriority = priority
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal("priority approval:", e)
	}
	if j, e := g.Execute(owner, p.ID, NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return s
}
func TestIPDBOrderFallsBackOnlyOnEmptyAndIdentifiesVersion(t *testing.T) {
	g := openTest(t)
	installOrderedDB(t, g, "z-first", 4, "", 1)
	second := installOrderedDB(t, g, "a-second", 4, "Synthetic second", 2)
	got, e := g.QueryIPDatabases(owner, "192.0.2.8")
	if e != nil || !got.Matched || got.Name != "a-second" || got.Region != "Synthetic second" || got.Version != 4 || got.Database == nil || got.Database.SHA256 != second.Database.SHA256 {
		t.Fatal(got, e)
	}
	if len(got.Steps) != 2 || got.Steps[0].Name != "z-first" || got.Steps[0].Status != "empty" || got.Steps[1].Status != "matched" {
		t.Fatal(got.Steps)
	}
}
func TestIPDBOrderNoMatchAndDisabledTraceAreDistinct(t *testing.T) {
	g := openTest(t)
	first := installOrderedDB(t, g, "first", 4, "", 1)
	installOrderedDB(t, g, "second", 4, "", 2)
	got, e := g.QueryIPDatabases(owner, "192.0.2.8")
	if e != nil || got.Matched || got.Database != nil || len(got.Steps) != 2 {
		t.Fatal(got, e)
	}
	first.Enabled = false
	p, e := g.Preview(owner, first)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, NewID())
	got, e = g.QueryIPDatabases(owner, "192.0.2.8")
	if e != nil || got.Matched || got.Steps[0].Status != "skipped_disabled" || got.Steps[1].Status != "empty" {
		t.Fatal(got, e)
	}
}
func TestIPDBOrderRejectsDuplicateActivePrioritiesAndSeparatesFamilies(t *testing.T) {
	g := openTest(t)
	first := installOrderedDB(t, g, "v4-first", 4, "first", 1)
	installOrderedDB(t, g, "v6-first", 6, "six", 1)
	third := installOrderedDB(t, g, "v4-second", 4, "second", 2)
	third.IPDBPriority = 1
	_, e := g.Preview(owner, third)
	code(t, e, "ipdb_priority_conflict")
	for _, n := range []int{-1, 5} {
		third.IPDBPriority = n
		_, e = g.Preview(owner, third)
		code(t, e, "ipdb_priority")
	}
	got, e := g.QueryIPDatabases(owner, "192.0.2.8")
	if e != nil || got.Region != "first" || len(got.Steps) != 1 {
		t.Fatal(got, e)
	}
	got, e = g.QueryIPDatabases(owner, "2001:db8::8")
	if e != nil || got.Region != "six" {
		t.Fatal(got, e)
	}
	first.Enabled = false
	p, e := g.Preview(owner, first)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, NewID())
	third.IPDBPriority = 1
	p, e = g.Preview(owner, third)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, NewID())
	_, e = g.Preview(owner, Spec{Kind: "ipdb", Name: first.Name, Enabled: true, Database: first.Database, IPDBPriority: 1})
	code(t, e, "ipdb_priority_conflict")
}
func TestIPDBOrderNeverLeaksOtherObjectsOrBypassesFailedPrimary(t *testing.T) {
	g := openTest(t)
	primary := installOrderedDB(t, g, "primary", 4, "", 1)
	installOrderedDB(t, g, "secondary", 4, "second", 2)
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"primary": true}
	_, e := g.QueryIPDatabases(scoped, "192.0.2.8")
	code(t, e, "forbidden")
	path := g.path
	g.Close()
	if e = os.WriteFile(filepath.Join(filepath.Dir(path), "ipdb", primary.Database.SHA256+".xdb"), []byte("damaged"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	_, e = g.QueryIPDatabases(owner, "192.0.2.8")
	code(t, e, "ipdb_unavailable")
}
func TestIPDBOrderZeroPriorityIsExplicitOnlyAndQueriesAreBounded(t *testing.T) {
	g := openTest(t)
	installOrderedDB(t, g, "solo", 4, "solo", 0)
	_, e := g.QueryIPDatabases(owner, "192.0.2.8")
	code(t, e, "ipdb_order_empty")
	got, e := g.QueryIPDatabase(owner, "solo", "192.0.2.8")
	if e != nil || got.Region != "solo" {
		t.Fatal(got, e)
	}
	s := g.state.Services[0]
	s.IPDBPriority = 1
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, NewID())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				got, e := g.QueryIPDatabases(owner, "192.0.2.8")
				if e != nil || got.Region != "solo" {
					t.Errorf("%+v %v", got, e)
				}
			}
		}()
	}
	wg.Wait()
	for i := 0; i < cap(g.ipdbReadBudget); i++ {
		g.ipdbReadBudget <- struct{}{}
	}
	_, e = g.QueryIPDatabases(owner, "192.0.2.8")
	code(t, e, "ipdb_busy")
	for len(g.ipdbReadBudget) > 0 {
		<-g.ipdbReadBudget
	}
	g.state.WriteBlocked = true
	_, e = g.QueryIPDatabases(owner, "192.0.2.8")
	code(t, e, "recovery_required")
}

func TestIPDBOrderDisabledDuplicateHasStableTraceOnEitherSideOfWinner(t *testing.T) {
	for _, tc := range []struct {
		name          string
		disabledFirst bool
		steps         []string
	}{{"a-disabled", false, []string{"a-disabled", "middle"}}, {"z-disabled", true, []string{"middle"}}} {
		t.Run(tc.name, func(t *testing.T) {
			g := openTest(t)
			disabled := func() {
				s := installOrderedDB(t, g, tc.name, 4, "must not win", 0)
				s.Enabled = false
				s.IPDBPriority = 1
				p, e := g.Preview(owner, s)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.Execute(owner, p.ID, NewID()); e != nil {
					t.Fatal(e)
				}
			}
			if tc.disabledFirst {
				disabled()
			}
			installOrderedDB(t, g, "middle", 4, "winner", 1)
			if !tc.disabledFirst {
				disabled()
			}
			got, e := g.QueryIPDatabases(owner, "192.0.2.8")
			if e != nil || got.Region != "winner" || got.Name != "middle" || len(got.Steps) != len(tc.steps) {
				t.Fatal(got, e)
			}
			for i, name := range tc.steps {
				if got.Steps[i].Name != name {
					t.Fatal(got.Steps)
				}
				if name != "middle" && got.Steps[i].Status != "skipped_disabled" {
					t.Fatal(got.Steps)
				}
			}
		})
	}
}
