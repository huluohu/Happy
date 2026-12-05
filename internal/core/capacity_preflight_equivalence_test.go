package core

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
	"time"
)

type preflightCaptureWriter struct {
	images []diskState
	failAt int
}

func (w *preflightCaptureWriter) Save(s diskState) error {
	w.images = append(w.images, clone(s))
	if len(w.images) == w.failAt {
		return fmt.Errorf("injected storage failure")
	}
	return nil
}

// Small synthetic one-service retained history, not the original actual128
// qualification. Gateway is genuinely opened; original tests cover real stores.
func preflightFixture(t *testing.T) (*Gateway, diskState, Plan) {
	t.Helper()
	g := openTest(t)
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	s := reserveHistoryFixture()
	s.Snapshots = s.Snapshots[:128]
	s.Version = 128
	s.AppliedVersion = 128
	s.Services[0].Enabled = true
	g.state = clone(s)
	before := copySpec(s.Services[0])
	after := copySpec(before)
	after.Enabled = false
	plan := Plan{ID: "fixed-plan", Actor: owner.Actor, Session: owner.Session, Version: 128, Expires: now.Add(time.Hour), Before: &before, After: after, Digest: digest(after)}
	return g, s, plan
}

// Normalize only the freshly generated Job ID and its typed references. No
// timestamps, private state, service fields, phases, or arbitrary strings ignored.
func normalizePreflightState(s diskState) diskState {
	s.Jobs = append([]Job(nil), s.Jobs...)
	s.Audit = append([]Audit(nil), s.Audit...)
	keys := make(map[string]string, len(s.Keys))
	for k, v := range s.Keys {
		keys[k] = v
	}
	s.Keys = keys
	id := ""
	for _, j := range s.Jobs {
		if j.PlanID == "fixed-plan" {
			id = j.ID
		}
	}
	if id == "" {
		return s
	}
	for i := range s.Jobs {
		if s.Jobs[i].ID == id {
			s.Jobs[i].ID = "generated-job"
		}
	}
	for i := range s.Audit {
		if s.Audit[i].JobID == id {
			s.Audit[i].JobID = "generated-job"
		}
	}
	for k, v := range s.Keys {
		if v == id {
			s.Keys[k] = "generated-job"
		}
	}
	return s
}
func TestReservedPreflightDifferential(t *testing.T) {
	for _, mode := range []string{"success", "ordinary", "cancelled", "expired", "stale", "viewer", "scope", "binding", "restore", "digest", "before", "max-version", "snapshots", "jobs", "keys", "audit", "pending-audit", "first-save", "second-save", "blocked", "closed"} {
		t.Run(mode, func(t *testing.T) {
			var previousState diskState
			var previousImages []diskState
			var previousJob Job
			var previousError string
			var previousRuntime map[string]string
			for pass := 0; pass < 2; pass++ {
				g, _, plan := preflightFixture(t)
				p := owner
				w := &preflightCaptureWriter{}
				g.writer = w
				switch mode {
				case "ordinary":
					g.state.Snapshots = g.state.Snapshots[:1]
				case "cancelled":
					plan.Cancelled = true
				case "expired":
					plan.Expires = g.now()
				case "stale":
					plan.Version--
				case "viewer":
					p.Role = "viewer"
				case "scope":
					p.Scoped = true
					p.ServiceNames = map[string]bool{"different": true}
				case "binding":
					plan.Session = "different"
				case "restore":
					plan.RestoreVersion = 1
				case "digest":
					plan.Digest = "different"
				case "before":
					plan.Before = nil
				case "max-version":
					g.state.Version = configurationMaxVersion
					plan.Version = g.state.Version
				case "snapshots":
					g.state.Snapshots = append(g.state.Snapshots, g.state.Snapshots...)
				case "jobs":
					g.state.Jobs = make([]Job, 10000)
				case "keys":
					for i := 0; i < 10000; i++ {
						g.state.Keys[fmt.Sprint(i)] = "existing"
					}
				case "audit":
					g.state.Audit = make([]Audit, 20000)
				case "pending-audit":
					g.state.Audit = make([]Audit, 19999)
					g.state.Jobs = append(g.state.Jobs, Job{ID: "other", Status: "running"})
				case "first-save":
					w.failAt = 1
				case "second-save":
					w.failAt = 2
				case "blocked":
					g.state.WriteBlocked = true
				case "closed":
					g.Close() // cancel actual workers before testing closed admission
				}
				g.mu.Lock()
				var j Job
				var err error
				if pass == 0 {
					j, err = g.executePlanBeforePreflightOptimizationLocked(p, plan, "test-key", p.Actor+":test-key")
				} else {
					j, err = g.executePlanLocked(p, plan, "test-key", p.Actor+":test-key")
				}
				g.mu.Unlock()
				e := ""
				if err != nil {
					e = err.Error()
				}
				if j.ID != "" {
					j.ID = "generated-job"
				}
				state := normalizePreflightState(g.state)
				images := make([]diskState, len(w.images))
				for i, img := range w.images {
					images[i] = normalizePreflightState(img)
				}
				if pass == 0 {
					previousState = state
					previousImages = images
					previousJob = j
					previousError = e
					previousRuntime = map[string]string{}
					for k, v := range g.runtime {
						previousRuntime[k] = v
					}
				} else {
					if e != previousError || !reflect.DeepEqual(j, previousJob) || !reflect.DeepEqual(state, previousState) || !reflect.DeepEqual(images, previousImages) || !reflect.DeepEqual(g.runtime, previousRuntime) {
						t.Fatalf("oracle mismatch mode=%s errors=%q/%q images=%d/%d state=%t job=%t runtime=%t", mode, previousError, e, len(previousImages), len(images), reflect.DeepEqual(state, previousState), reflect.DeepEqual(j, previousJob), reflect.DeepEqual(g.runtime, previousRuntime))
					}
					if mode == "success" && (e != "" || len(images) != 2 || j.Status != "succeeded") {
						t.Fatal("positive control", e, len(images), j.Status)
					}
					if mode != "success" && mode != "ordinary" && mode != "first-save" && mode != "second-save" && (e == "" || len(images) != 0) {
						t.Fatal("rejection wrote", e, len(images))
					}
				}
			}
		})
	}
}

// Structural regression, not a performance threshold. Behavioral equivalence
// is independently asserted above and by the existing transaction tests.
func TestReservedPreflightSingleProjectionControlFlow(t *testing.T) {
	parse := func(path, name string) *ast.BlockStmt {
		t.Helper()
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name {
				return fn.Body
			}
		}
		t.Fatal("missing function", name)
		return nil
	}
	calls := func(n ast.Node, name string) bool {
		found := false
		ast.Inspect(n, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch f := c.Fun.(type) {
				case *ast.SelectorExpr:
					if f.Sel.Name == name {
						found = true
					}
				case *ast.Ident:
					if f.Name == name {
						found = true
					}
				}
			}
			return true
		})
		return found
	}
	body := parse("gateway.go", "executePlanLocked")
	branch, capacity := -1, -1
	for i, s := range body.List {
		if x, ok := s.(*ast.IfStmt); ok {
			if c, ok := x.Cond.(*ast.Ident); ok && c.Name == "reserveStop" && x.Init == nil && x.Else == nil && len(x.Body.List) == 1 {
				ret, ok := x.Body.List[0].(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					t.Fatal("reserved branch must return exactly one execution call")
				}
				call, ok := ret.Results[0].(*ast.CallExpr)
				if !ok {
					t.Fatal("reserved return is not call")
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "executeReserveStopLocked" {
					t.Fatal("wrong reserved execution")
				}
				receiver, ok := sel.X.(*ast.Ident)
				if !ok || receiver.Name != "g" || len(call.Args) != 4 {
					t.Fatal("wrong reserved receiver/arguments")
				}
				for n, want := range []string{"p", "plan", "j", "index"} {
					arg, ok := call.Args[n].(*ast.Ident)
					if !ok || arg.Name != want {
						t.Fatal("reserved arguments changed")
					}
				}
				branch = i
			}
		}
		if calls(s, "operationCapacity") {
			capacity = i
		}
	}
	if branch < 0 || capacity < 0 || branch >= capacity {
		t.Fatalf("reserved dispatch %d must precede generic discarded capacity %d", branch, capacity)
	}
	retained := parse("configuration_stop.go", "executeReserveStopLocked")
	pending, check, save := -1, -1, -1
	for i, s := range retained.List {
		if calls(s, "reserveStopPending") {
			pending = i
		}
		if calls(s, "reserveStopCapacity") {
			check = i
		}
		if calls(s, "Save") && save < 0 {
			save = i
		}
	}
	if pending < 0 || check <= pending || save <= check {
		t.Fatalf("required final pending/capacity before first Save missing: %d %d %d", pending, check, save)
	}
}
func BenchmarkReservedPreflightProjection(b *testing.B) {
	s := reserveHistoryFixture()
	s.Snapshots = s.Snapshots[:128]
	s.Version = 128
	s.AppliedVersion = 128
	s.Services[0].Enabled = true
	before := s.Services[0]
	after := before
	after.Enabled = false
	plan := Plan{ID: "fixed-plan", Before: &before, After: after, Digest: digest(after)}
	j := Job{ID: "fixed-job", PlanID: plan.ID, Actor: owner.Actor, Service: after.Name, Status: "running", At: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC), Version: 129}
	for _, copies := range []int{2, 1} {
		b.Run(fmt.Sprintf("projections%d", copies), func(b *testing.B) {
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				for k := 0; k < copies; k++ {
					if err := reserveStopCapacity(reserveStopPending(s, plan, j, "fixed-key"), j); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
