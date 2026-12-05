package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileSchema19Preservation(t *testing.T) {
	for _, schema := range []int{3, 12, 16, 17, 18} {
		s := transferDiskFixture(t, schema)
		raiseStateFeatureSchema(&s)
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		var out diskState
		if e = json.Unmarshal(raw, &out); e != nil || out.Schema != schema {
			t.Fatal(schema, e)
		}
	}
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	s := clone(g.state)
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = localDecodeState(raw); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"schema":19`, `"schema":18`, 1), strings.Replace(string(raw), `"privateFiles":`, `"PrivateFiles":`, 1), strings.Replace(string(raw), `"phase":"ready"`, `"phase":"ready","phase":"ready"`, 1), strings.Replace(string(raw), `"operation":"files.initialize",`, "", 1)} {
		var out diskState
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("invalid guard admitted")
		}
		if _, e := localDecodeState([]byte(bad)); e == nil {
			t.Fatal("local decoder accepted guard")
		}
		path := filepath.Join(localPrivateDir(t), "state.json")
		privateTestWrite(t, path, []byte(bad))
		if _, e := load(path); e == nil {
			t.Fatal("load accepted guard")
		}
	}
	s.PrivateFiles = nil
	raw, _ = json.Marshal(s)
	var out diskState
	if json.Unmarshal(raw, &out) == nil {
		t.Fatal("schema19 without guard")
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ = json.Marshal(public)
	if strings.Contains(string(raw), "privateFiles") || strings.Contains(string(raw), g.state.PrivateFiles.StoreID) {
		t.Fatal("private guard leaked")
	}
}
func TestFileSchemaInitializerJobClosedCodec(t *testing.T) {
	j := Job{Operation: "files.initialize", PlanID: strings.Repeat("a", 48), ID: strings.Repeat("b", 48), Actor: "actor-presentation", Digest: strings.Repeat("c", 64), Status: "running", Version: 0, At: time.Date(2026, 11, 9, 1, 2, 3, 0, time.UTC)}
	for _, v := range []struct{ s, c string }{{"running", ""}, {"succeeded", ""}, {"unknown", "interrupted"}, {"unknown", "persistence_uncertain"}} {
		j.Status, j.Code = v.s, v.c
		raw, e := json.Marshal(j)
		if e != nil {
			t.Fatal(e)
		}
		var out Job
		if e = json.Unmarshal(raw, &out); e != nil || out.Version != 0 || out.At != j.At {
			t.Fatal(e)
		}
		for _, key := range []string{"service", "restoreVersion", "stun", "wol", "sessionSelection"} {
			if strings.Contains(string(raw), `"`+key+`"`) {
				t.Fatal("forbidden field", key)
			}
		}
	}
	j.Status, j.Code = "running", ""
	raw, _ := json.Marshal(j)
	base := string(raw)
	bad := []string{strings.Replace(base, `"operation":`, `"Operation":`, 1), strings.Replace(base, `"version":0,`, "", 1), strings.Replace(base, `"status":"running"`, `"status":"failed"`, 1), strings.Replace(base, `"status":"running"`, `"status":"running","code":""`, 1), strings.Replace(base, `"id":`, `"id":"`+j.ID+`","id":`, 1)}
	for _, k := range []string{"service", "restoreVersion", "stun", "wol", "sessionSelection", "key"} {
		bad = append(bad, strings.TrimSuffix(base, "}")+`,"`+k+`":null}`)
	}
	for _, s := range bad {
		var out Job
		if json.Unmarshal([]byte(s), &out) == nil {
			t.Fatal("closed codec admitted", s)
		}
	}

	// Required presence and exact spelling are independent of zero values.
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		t.Fatal(e)
	}
	for key := range fields {
		copy := map[string]json.RawMessage{}
		for k, v := range fields {
			if k != key {
				copy[k] = v
			}
		}
		missing, _ := json.Marshal(copy)
		// Without its discriminator this is intentionally still a legacy Job
		// to the generic decoder. The feature-scoped codec and guarded envelope
		// provide the context that makes operation mandatory.
		type plain Job
		var decoded plain
		if e := json.Unmarshal(missing, &decoded); e != nil {
			t.Fatal(e)
		}
		if validateFileInitializationJobJSON(missing, Job(decoded)) == nil {
			t.Fatal("feature codec accepted missing", key)
		}
		var out Job
		if key != "operation" && json.Unmarshal(missing, &out) == nil {
			t.Fatal("tagged job accepted missing", key)
		}
	}
	for _, bad := range []string{
		strings.TrimSuffix(base, "}") + `,"operation":"legacy"}`,
		strings.Replace(base, `"actor":"actor-presentation"`, `"actor":"\ud800"`, 1),
		strings.Replace(base, `"id":`, `"\u0069d":"`+j.ID+`","id":`, 1),
		strings.Replace(base, `"version":0`, `"version":9007199254740992`, 1),
		strings.Replace(base, `"status":"running"`, `"status":"unknown"`, 1),
	} {
		var out Job
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("ambiguous initializer", bad)
		}
	}
	j.Status = "failed"
	if _, e := json.Marshal(j); e == nil {
		t.Fatal("encoded invalid initializer")
	}
	var legacy Job
	if e := json.Unmarshal([]byte(`{"Operation":"legacy","Status":"failed","oddLegacy":true}`), &legacy); e != nil {
		t.Fatal("legacy decoder tightened", e)
	}
}

func TestFileSchemaOldBinaryRefusesGuard(t *testing.T) {
	old := os.Getenv("HAPPY_FILE_OLD_BINARY")
	if old == "" {
		t.Skip("old source binary fixture supplied by Task 5 verification script")
	}
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	g.Close()
	before := privateTestBytes(t, g.path)
	index := privateTestBytes(t, filepath.Join(fileInitRoot(g), privateFileIndex))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, old, "-data", filepath.Dir(g.path), "-recovery-inspect", g.path).CombinedOutput()
	if e != nil {
		t.Fatal(string(out), e)
	}
	var report RecoveryInspection
	if e = json.Unmarshal(out, &report); e != nil || report.Source.Format != "invalid" || report.Candidate.Format != "invalid" || report.GrantIssued || report.ApplyAvailable {
		t.Fatal(report, string(out), e)
	}
	if !bytes.Equal(before, privateTestBytes(t, g.path)) || !bytes.Equal(index, privateTestBytes(t, filepath.Join(fileInitRoot(g), privateFileIndex))) {
		t.Fatal("old inspector wrote")
	}
	// Old normal startup intentionally binds its management socket first. It must
	// still fail before service restoration, bootstrap/state saves or HTTP Serve.
	out, e = exec.CommandContext(ctx, old, "-data", filepath.Dir(g.path), "-listen", freeAddress(t)).CombinedOutput()
	if e == nil || !strings.Contains(string(out), "invalid_state") {
		t.Fatal("old startup did not refuse guard", string(out), e)
	}
	if !bytes.Equal(before, privateTestBytes(t, g.path)) || !bytes.Equal(index, privateTestBytes(t, filepath.Join(fileInitRoot(g), privateFileIndex))) {
		t.Fatal("old startup changed coupled state")
	}
	t.Logf("actual old inspector refused schema19; normal startup refused after bounded management bind and before HTTP serving: %s", strings.TrimSpace(string(out)))
}

// The guard names one original receipt, not merely an ID that any legacy Job
// can shadow. Keep this check scoped to guarded state, without tightening legacy.
func TestFileSchemaGuardRejectsShadowReceipt(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	s := clone(g.state)
	original := s.Jobs[len(s.Jobs)-1]
	for _, field := range []string{"id", "planId"} {
		t.Run(field, func(t *testing.T) {
			shadow := Job{Operation: "legacy", ID: strings.Repeat("e", 48), PlanID: strings.Repeat("f", 48), Status: "succeeded"}
			if field == "id" {
				shadow.ID = original.ID
			} else {
				shadow.PlanID = original.PlanID
			}
			next := clone(s)
			next.Jobs = append([]Job{shadow}, next.Jobs...)
			raw, e := json.Marshal(next)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(localPrivateDir(t), "state.json")
			privateTestWrite(t, path, raw)
			if _, e = load(path); e == nil {
				t.Fatal("guard admitted shadow receipt")
			}
		})
	}
	g.mu.Lock()
	g.state.Jobs = append([]Job{{Operation: "legacy", ID: original.ID, Status: "succeeded"}}, g.state.Jobs...)
	_, ready := g.fileBrowserReadyStoreLocked()
	g.mu.Unlock()
	if ready {
		t.Fatal("ready seam accepted a non-initializer receipt")
	}
}
