package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

// These tests catch undercounted JSON escaping/history amplification and reserve
// admission that silently changes content. All sockets are owned loopback HTTP/1.
func textCapacityBody() string { return strings.Repeat("\"\\<&\n\t中", 910) + "ab" } // 9*910+2 = 8192 UTF-8 bytes.
func textCapacityStart(t *testing.T, g *Gateway, p Principal, name string, maximum ...bool) Spec {
	t.Helper()
	s := textSpecFixture()
	s.Name, s.Listen, s.Enabled = name, freeAddress(t), true
	s.HTTPText.Body = "original-text-世界\n\t<&\n"
	if len(maximum) > 0 && maximum[0] {
		s.HTTPText.Body = textCapacityBody()
	}
	capacityStopApply(t, g, p, s, "start-"+name)
	return copySpec(g.state.Services[len(g.state.Services)-1])
}
func textReserveSeed(t *testing.T, g *Gateway) {
	t.Helper()
	// Avoid repeatedly cloning the entire growing history during fixture setup.
	// Each snapshot owns its policies, just like codec-decoded saved history.
	for len(g.state.Snapshots) < 128 {
		services := make([]Spec, len(g.state.Services))
		for i, spec := range g.state.Services {
			services[i] = copySpec(spec)
		}
		g.state.Snapshots = append(g.state.Snapshots, ConfigSnapshot{Version: uint64(len(g.state.Snapshots)), Services: services})
	}
	g.state.Version, g.state.AppliedVersion = 128, 128
	if e := save(g.path, g.state); e != nil {
		t.Fatal(e)
	}
}
func textCapacityServe(t *testing.T, s Spec) {
	t.Helper()
	res, e := textClient(t).Get("http://" + s.Listen + "/")
	if e != nil {
		t.Fatal("owned text listener unavailable", e)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil || !bytes.Equal(b, []byte(s.HTTPText.Body)) || res.StatusCode != s.HTTPText.Status {
		t.Fatal("text representation differs", e)
	}
}
func textCapacityNoMutation(t *testing.T, g *Gateway, before []byte, writer *reserveStopWriter, disk []byte) {
	t.Helper()
	after, e := json.Marshal(g.state)
	if e != nil || !bytes.Equal(before, after) || len(writer.images) != 0 {
		t.Fatal("capacity failure mutated state or wrote receipt", e)
	}
	now, e := os.ReadFile(g.path)
	if e != nil || !bytes.Equal(disk, now) {
		t.Fatal("capacity failure changed durable image", e)
	}
}
func TestHTTPTextCapacityProjection(t *testing.T) {
	for _, phase := range []string{"preview", "execute"} {
		t.Run(phase, func(t *testing.T) {
			g, p := textGateway(t)
			s := textCapacityStart(t, g, p, "bounded", true)
			s.Enabled = false
			capacityStopApply(t, g, p, s, "bounded-stop")
			next := copySpec(s)
			next.HTTPText.Status = 503
			plan, e := g.Preview(p, next)
			if e != nil {
				t.Fatal(e)
			}
			if len(s.HTTPText.Body) != 8192 {
				t.Fatal("fixture not maximal")
			}
			encoded, e := json.Marshal(s.HTTPText.Body)
			if e != nil || len(encoded) <= 8192 {
				t.Fatal("fixture lacks escaping amplification", e)
			}
			g.state.Runtime = map[string]string{"padding": ""}
			raw, e := json.Marshal(g.state)
			if e != nil {
				t.Fatal(e)
			}
			// The current real encoded image fits; its next retained full text image does not.
			g.state.Runtime["padding"] = strings.Repeat("p", stateMaxBytes-stateRecoveryReserve-len(raw)-1024)
			if e = stateCapacity(g.state); e != nil {
				t.Fatal("pre-operation image must fit", e)
			}
			if e = save(g.path, g.state); e != nil {
				t.Fatal(e)
			}
			before := textImage(t, g.state)
			disk, e := os.ReadFile(g.path)
			if e != nil {
				t.Fatal(e)
			}
			w := &reserveStopWriter{path: g.path}
			g.writer = w
			if phase == "preview" {
				_, e = g.Preview(p, next)
			} else {
				_, e = g.Execute(p, plan.ID, "overflow-execute")
			}
			code(t, e, "storage_limit")
			textCapacityNoMutation(t, g, before, w, disk)
		})
	}
}
func TestHTTPTextExactStopAtHistoryLimit(t *testing.T) {
	g, p := textGateway(t)
	s := textCapacityStart(t, g, p, "exact", true)
	textReserveSeed(t, g)
	history := textImage(t, diskState{State: State{Snapshots: g.state.Snapshots}})
	original := copySpec(s)
	s.Enabled = false
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(plan.After, s) {
		t.Fatal("stop review changed approved bytes")
	}
	j, e := g.Execute(p, plan.ID, "exact-stop")
	if e != nil || j.Status != "succeeded" {
		t.Fatal("exact stop failed", e)
	}
	capacityStopAssertClosed(t, s.Listen)
	if len(g.state.Snapshots) != 129 || g.state.Schema != 20 || !reflect.DeepEqual(g.state.Services[0], s) {
		t.Fatal("stop changed policy or history floor")
	}
	if !bytes.Equal(history, textImage(t, diskState{State: State{Snapshots: g.state.Snapshots[:128]}})) {
		t.Fatal("original history mutated")
	}
	for _, snap := range g.state.Snapshots {
		if len(snap.Services) == 0 {
			continue
		}
		if snap.Services[0].HTTPText.Body != original.HTTPText.Body || digest(snap.Services[0]) != digest(original) {
			t.Fatal("original body/digest lost")
		}
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("valid tail reopen", e)
	}
	defer reopened.Close()
	if len(reopened.state.Snapshots) != 129 || !reflect.DeepEqual(reopened.state.Services[0], s) {
		t.Fatal("reopen changed stop")
	}
	for _, snap := range reopened.state.Snapshots {
		if len(snap.Services) == 0 {
			continue
		}
		if snap.Services[0].HTTPText.Body != original.HTTPText.Body || digest(snap.Services[0]) != digest(original) {
			t.Fatal("reopen changed history body/digest")
		}
	}
}
func TestHTTPTextStopIdentity(t *testing.T) {
	g, p := textGateway(t)
	original := textCapacityStart(t, g, p, "identity")
	textReserveSeed(t, g)
	before := textImage(t, g.state)
	disk, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	w := &reserveStopWriter{path: g.path}
	g.writer = w
	for _, mode := range []string{"byte", "status", "action", "auth", "header"} {
		t.Run(mode, func(t *testing.T) {
			s := copySpec(original)
			s.Enabled = false
			switch mode {
			case "byte":
				s.HTTPText.Body = s.HTTPText.Body[:len(s.HTTPText.Body)-1] + "c"
			case "status":
				s.HTTPText.Status = 503
			case "action":
				s.HTTPAction = "proxy"
				s.HTTPText = nil
				s.Target = "127.0.0.1:19090"
			case "auth":
				s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
			case "header":
				s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Changed", Value: "yes"}}
			}
			if _, ok := exactStopAfter(original, s); ok {
				t.Fatal("changed policy is exact stop")
			}
			if _, e = g.Preview(p, s); e == nil {
				t.Fatal("changed policy borrowed reserve")
			}
			textCapacityNoMutation(t, g, before, w, disk)
			textCapacityServe(t, original)
		})
	}
}
func TestHTTPTextCapacityBudgets(t *testing.T) {
	for _, mode := range []string{"jobs", "keys", "audit", "version", "bytes"} {
		t.Run(mode, func(t *testing.T) {
			g, p := textGateway(t)
			s := textCapacityStart(t, g, p, "budget")
			textReserveSeed(t, g)
			s.Enabled = false
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "jobs":
				g.state.Jobs = make([]Job, 10000)
			case "keys":
				for len(g.state.Keys) < 10000 {
					g.state.Keys[fmt.Sprint(len(g.state.Keys))] = "synthetic"
				}
			case "audit":
				g.state.Audit = make([]Audit, 20000)
			case "version":
				g.state.Version = configurationMaxVersion
				plan.Version = configurationMaxVersion
				g.plans[plan.ID] = plan
			case "bytes":
				g.state.Runtime = map[string]string{"padding": strings.Repeat("x", stateMaxBytes)}
			}
			before := textImage(t, g.state)
			disk, e := os.ReadFile(g.path)
			if e != nil {
				t.Fatal(e)
			}
			w := &reserveStopWriter{path: g.path}
			g.writer = w
			_, e = g.Execute(p, plan.ID, "budget-stop")
			want := "capacity"
			if mode == "bytes" {
				want = "storage_limit"
			}
			code(t, e, want)
			textCapacityNoMutation(t, g, before, w, disk)
			if _, e = g.Preview(p, s); e == nil {
				t.Fatal("exhausted preview admitted")
			}
			textCapacityNoMutation(t, g, before, w, disk)
			s.Enabled = true
			textCapacityServe(t, s)
		})
	}
}
func TestHTTPTextReserveFailureClosesOnlyAffected(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("write%d-after%t", at, after), func(t *testing.T) {
				g, p := textGateway(t)
				a := textCapacityStart(t, g, p, "affected")
				b := textCapacityStart(t, g, p, "unrelated")
				textReserveSeed(t, g)
				oldJobs := append([]Job{}, g.state.Jobs...)
				a.Enabled = false
				plan, e := g.Preview(p, a)
				if e != nil {
					t.Fatal(e)
				}
				writer := &failingWriter{path: g.path, at: at, after: after}
				g.writer = writer
				_, e = g.Execute(p, plan.ID, "original-reserved-stop")
				code(t, e, "outcome_unknown")
				capacityStopAssertClosed(t, a.Listen)
				textCapacityServe(t, b)
				var original Job
				for _, j := range g.state.Jobs {
					if j.PlanID == plan.ID {
						original = j
					}
				}
				if original.ID == "" || original.Status != "unknown" || original.Digest != plan.Digest || g.state.Keys[p.Actor+":original-reserved-stop"] != original.ID || !g.state.WriteBlocked {
					t.Fatal("original unknown receipt lost")
				}
				for i, j := range oldJobs {
					if !sameTransferJob(j, g.state.Jobs[i]) {
						t.Fatal("unrelated receipt changed")
					}
				}
				calls := writer.calls
				_, e = g.Execute(p, plan.ID, "original-reserved-stop")
				code(t, e, "unauthorized")
				if writer.calls != calls {
					t.Fatal("retired session replayed write")
				}
				// A persistence fence also blocks fresh authentication. Do not
				// bypass it to read the receipt: retain its exact identity in
				// the fenced state until the explicit recovery workflow.
				beforeRetry := textImage(t, g.state)
				_, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-after-fence")
				code(t, e, "unauthorized")
				if writer.calls != calls || !bytes.Equal(beforeRetry, textImage(t, g.state)) {
					t.Fatal("fenced authentication altered original outcome")
				}
				raw := textImage(t, g.state)
				if len(raw) > stateMaxBytes-stateRecoveryReserve {
					t.Fatal("fault consumed recovery byte reserve")
				}
			})
		}
	}
}
