package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/autoddnsmodel"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const autoFixtureClock = "2026-11-18T00:00:00.000000000Z"

func autoFixtureMeta(t *testing.T, kind string, record any, size int) json.RawMessage {
	t.Helper()
	w := struct {
		Format  int    `json:"format"`
		Kind    string `json:"kind"`
		Record  any    `json:"record"`
		Padding string `json:"padding"`
	}{1, kind, record, ""}
	b, e := json.Marshal(w)
	if e != nil || len(b) > size {
		t.Fatal("metadata fixture invalid", e)
	}
	w.Padding = strings.Repeat(" ", size-len(b))
	b, e = json.Marshal(w)
	if e != nil || len(b) != size {
		t.Fatal("metadata fixture width", e)
	}
	return b
}
func autoFixtureDomain(t *testing.T) *privateAutoDNS {
	t.Helper()
	a := &privateAutoDNS{Format: 1, Header: autoFixtureMeta(t, "header", autoDNSHeader{1, 0, autoFixtureClock}, 4096), Policies: make([]json.RawMessage, 8), Runs: make([]json.RawMessage, 258), Fences: make([]json.RawMessage, 128), Summaries: make([]json.RawMessage, 8), ControlReceipts: make([]json.RawMessage, 64)}
	r, e := autoddnsmodel.EncodeRunSlot(nil)
	if e != nil {
		t.Fatal(e)
	}
	f, e := autoddnsmodel.EncodeFenceSlot(nil)
	if e != nil {
		t.Fatal(e)
	}
	for i := range a.Policies {
		a.Policies[i] = autoFixtureMeta(t, "policy", nil, 8192)
		a.Summaries[i] = autoFixtureMeta(t, "summary", nil, 4096)
	}
	for i := range a.ControlReceipts {
		a.ControlReceipts[i] = autoFixtureMeta(t, "control", nil, 4096)
	}
	for i := range a.Runs {
		a.Runs[i] = append([]byte{}, r...)
	}
	for i := range a.Fences {
		a.Fences[i] = append([]byte{}, f...)
	}
	return a
}
func autoFormalGateway(t *testing.T) (*Gateway, string) {
	t.Helper()
	path := filepath.Join(localPrivateDir(t), "state.json")
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "auto-owner", DisplayName: "Owned auto fixture"}, localSyntheticPassword)
	if e != nil {
		c.Close()
		t.Fatal(e)
	}
	if _, e = c.Execute(p.ID, true); e != nil {
		c.Close()
		t.Fatal(e)
	}
	c.Close()
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	g.state.Schema = 35
	if e = g.writer.Save(g.state); e != nil {
		t.Fatal(e)
	}
	if _, e = load(path); e != nil {
		t.Fatal("35 positive", e)
	}
	return g, path
}
func TestAutoDNSStorageActualIdentityEnvelopeRoundTrip(t *testing.T) {
	g, path := autoFormalGateway(t)
	oldIdentity, e := g.state.Identity.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	s := g.state
	s.Schema = 36
	s.AutoDNS = autoFixtureDomain(t)
	if e = (fileStateWriter{path}).Save(s); e != nil {
		t.Fatal("36 actualsave", e)
	}
	got, e := load(path)
	if e != nil {
		t.Fatal("36 actualreadback rejected", e)
	}
	raw, e := json.Marshal(got)
	if e != nil || got.AutoDNS == nil {
		t.Fatal("private domain lost", e)
	}
	identity, e := got.Identity.MarshalPrivate()
	if e != nil || !bytes.Equal(identity, oldIdentity) {
		t.Fatal("identity changed")
	}
	t.Logf("ACTUAL_INERT_DISK_BYTES=%d", len(raw))
	copied, e := cloneAutoStateChecked(got)
	if e != nil || copied.AutoDNS == nil {
		t.Fatal("checked clone lost domain", e)
	}
	legacy := clone(got)
	if legacy.AutoDNS == nil {
		t.Fatal("generic clone incompatibility")
	}
	public, _ := json.Marshal(got.State)
	if bytes.Contains(public, []byte("autoDNS")) {
		t.Fatal("private state leaked public")
	}
}
func TestAutoDNSStorageCommitUsesLatestStateAndStableOuter(t *testing.T) {
	g, path := autoFormalGateway(t)
	a := autoFixtureDomain(t)
	u, e := g.commitAutoReplacementLocked(a)
	if e != nil || u != nil {
		t.Fatal("initial install refused", e)
	}
	before, _ := json.Marshal(g.state)
	next, e := cloneAutoStateChecked(g.state)
	if e != nil {
		t.Fatal(e)
	}
	next.AutoDNS.Header = autoFixtureMeta(t, "header", autoDNSHeader{2, 0, autoFixtureClock}, 4096)
	if g.state.Runtime == nil {
		g.state.Runtime = map[string]string{}
	}
	g.state.Runtime["independent-change"] = "preserve"
	u, e = g.commitAutoReplacementLocked(next.AutoDNS)
	if e != nil || u != nil || g.state.Runtime["independent-change"] != "preserve" {
		t.Fatal("commit overwrote latest outer", e)
	}
	got, e := load(path)
	if e != nil || got.Runtime["independent-change"] != "preserve" {
		t.Fatal("actualreadback lost concurrentchange", e)
	}
	after, _ := json.Marshal(got)
	if len(after) <= len(before) {
		t.Fatal("fixture independentchange not reflected")
	}
	bad := *a
	bad.Header = autoFixtureMeta(t, "header", autoDNSHeader{3, 1, autoFixtureClock}, 4096)
	if _, e = g.commitAutoReplacementLocked(&bad); e == nil {
		t.Fatal("nonzero controlseq admitted without controls")
	}
}

type autoFailWriter struct {
	base  stateWriter
	after bool
	calls int
}

func (w *autoFailWriter) Save(s diskState) error {
	w.calls++
	if w.after {
		if e := w.base.Save(s); e != nil {
			return e
		}
	}
	return errors.New("synthetic ACK failure")
}
func TestAutoDNSStorageLostACKReportsImagesWithoutInventedOutcome(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g, path := autoFormalGateway(t)
			if _, e := g.commitAutoReplacementLocked(autoFixtureDomain(t)); e != nil {
				t.Fatal(e)
			}
			old, _ := json.Marshal(g.state.AutoDNS)
			next, e := cloneAutoStateChecked(g.state)
			if e != nil {
				t.Fatal(e)
			}
			next.AutoDNS.Header = autoFixtureMeta(t, "header", autoDNSHeader{2, 0, autoFixtureClock}, 4096)
			fw := &autoFailWriter{base: fileStateWriter{path}, after: after}
			g.writer = fw
			u, e := g.commitAutoReplacementLocked(next.AutoDNS)
			if e == nil || u == nil || u.old == nil || u.candidate == nil || !g.state.WriteBlocked || fw.calls != 1 {
				t.Fatal("uncertain commit not fenced once", e)
			}
			ram, _ := json.Marshal(g.state.AutoDNS)
			if !bytes.Equal(old, ram) {
				t.Fatal("writefailure invented RAM outcome")
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			var disk diskState
			if e = json.Unmarshal(raw, &disk); e != nil {
				t.Fatal(e)
			}
			var h autoDNSHeader
			var w struct {
				Record json.RawMessage `json:"record"`
			}
			json.Unmarshal(disk.AutoDNS.Header, &w)
			json.Unmarshal(w.Record, &h)
			want := uint64(1)
			if after {
				want = 2
			}
			if h.Version != want {
				t.Fatal("disk truth misclassified", h.Version, want)
			}
		})
	}
}
