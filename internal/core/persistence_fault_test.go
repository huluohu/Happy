package core

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

type failingWriter struct {
	path      string
	calls, at int
	after     bool
}

func (w *failingWriter) Save(s diskState) error {
	w.calls++
	if w.calls == w.at && !w.after {
		return errors.New("injected write failure")
	}
	if e := save(w.path, s); e != nil {
		return e
	}
	if w.calls == w.at {
		return errors.New("injected post-rename sync failure")
	}
	return nil
}
func TestAmbiguousCommitFencesFurtherWrites(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	p, _ := g.Preview(owner, s)
	g.writer = &failingWriter{path: g.path, at: 2, after: true}
	_, e := g.Execute(owner, p.ID, "ambiguous")
	code(t, e, "outcome_unknown")
	disk, e := load(g.path)
	if e != nil || len(disk.Services) != 1 {
		t.Fatal(disk, e)
	}
	other := s
	other.Name = "other"
	other.Listen = freeAddress(t)
	_, e = g.Preview(owner, other)
	code(t, e, "recovery_required")
	state, _ := g.Snapshot(owner)
	if !state.WriteBlocked || state.Jobs[0].Status != "unknown" {
		t.Fatal(state)
	}
	retry, e := g.Execute(owner, p.ID, "ambiguous")
	if e != nil || retry.Status != "unknown" {
		t.Fatal(retry, e)
	}
	disk, _ = load(g.path)
	if len(disk.Services) != 1 || disk.Services[0].Name != s.Name {
		t.Fatal("committed config lost", disk)
	}
}
func TestFailedTerminalSaveNeverLeavesPhantomRunningJob(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	p, _ := g.Preview(owner, s)
	busy, e := net.Listen("tcp4", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer busy.Close()
	g.writer = &failingWriter{path: g.path, at: 2}
	_, e = g.Execute(owner, p.ID, "failed-save")
	code(t, e, "outcome_unknown")
	job, e := g.Execute(owner, p.ID, "failed-save")
	if e != nil || job.Status != "unknown" {
		t.Fatal(job, e)
	}
}
func TestStoreRejectsMissingSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(p, []byte(`{}`), 0600)
	g, e := Open(p)
	if e == nil {
		g.Close()
		t.Fatal("missing schema accepted")
	}
}

func TestDuplicateSavedServiceNamesAreRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	raw := `{"schema":2,"services":[{"name":"same","listen":"127.0.0.1:18880","target":"127.0.0.1:18881","enabled":false},{"name":"same","listen":"127.0.0.1:18882","target":"127.0.0.1:18883","enabled":false}]}`
	os.WriteFile(path, []byte(raw), 0600)
	g, e := Open(path)
	if e == nil {
		g.Close()
		t.Fatal("duplicate config accepted")
	}
}
