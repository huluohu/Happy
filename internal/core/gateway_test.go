package core

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var owner = Principal{Actor: "local-owner", Session: "session-a", Role: "owner"}

func openTest(t *testing.T) *Gateway {
	t.Helper()
	g, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return g
}
func echo(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}
func freeAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	l.Close()
	return a
}
func freeAddresses(t *testing.T, n int) []string {
	t.Helper()
	// Reserve every address at once. A probe that releases its port before the
	// next one starts can hand out the same port twice when ports are scarce,
	// and two listeners on one address fail validation as http_rule_conflict.
	listeners := make([]net.Listener, n)
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	addresses := make([]string, n)
	for i := range listeners {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		listeners[i] = l
		addresses[i] = l.Addr().String()
	}
	return addresses
}
func spec(t *testing.T) Spec {
	target := echo(t)
	return Spec{Name: "album", Listen: freeAddress(t), Target: target, Enabled: true}
}
func code(t *testing.T, err error, want string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != want {
		t.Fatalf("want %s, got %v", want, err)
	}
}
func TestACLAndValidation(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	viewer := owner
	viewer.Role = "viewer"
	_, e := g.Preview(viewer, s)
	code(t, e, "forbidden")
	_, e = g.Snapshot(Principal{})
	code(t, e, "unauthorized")
	for _, bad := range []Spec{{Name: "x", Listen: "0.0.0.0:8080", Target: s.Target, Enabled: true}, {Name: "x", Listen: s.Listen, Target: "localhost:80", Enabled: true}, {Name: "x", Listen: s.Listen, Target: s.Listen, Enabled: true}, {Name: "../x", Listen: s.Listen, Target: s.Target, Enabled: true}} {
		_, e = g.Preview(owner, bad)
		code(t, e, "invalid_spec")
	}
}
func TestApprovalBindingExpiryCancelAndConflict(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	other := owner
	other.Session = "other"
	_, e = g.Execute(other, p.ID, "key-a")
	code(t, e, "approval_binding")
	if e = g.Cancel(owner, p.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p.ID, "key-a")
	code(t, e, "cancelled")
	p, _ = g.Preview(owner, s)
	g.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	_, e = g.Execute(owner, p.ID, "key-a")
	code(t, e, "approval_expired")
	g.now = time.Now
	p, _ = g.Preview(owner, s)
	p2, _ := g.Preview(owner, s)
	if _, e = g.Execute(owner, p.ID, "key-a"); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p2.ID, "key-b")
	code(t, e, "config_conflict")
}
func TestRealForwardIdempotencyAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	s := spec(t)
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "same-key")
	if e != nil || j.Status != "succeeded" {
		t.Fatalf("%+v %v", j, e)
	}
	j2, e := g.Execute(owner, p.ID, "same-key")
	if e != nil || j2.ID != j.ID {
		t.Fatal("retry did not return original job", e)
	}
	s2 := s
	s2.Target = echo(t)
	p2, _ := g.Preview(owner, s2)
	_, e = g.Execute(owner, p2.ID, "same-key")
	code(t, e, "idempotency_conflict")
	assertEcho(t, s.Listen)
	state, _ := g.Snapshot(owner)
	if state.Version != 1 || len(state.Audit) != 1 {
		t.Fatalf("%+v", state)
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	assertEcho(t, s.Listen)
	state, _ = g.Snapshot(owner)
	if state.Version != 1 || state.AppliedVersion != 1 {
		t.Fatal(state)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
}
func assertEcho(t *testing.T, address string) {
	t.Helper()
	c, e := net.DialTimeout("tcp", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("happy"))
	b := make([]byte, 5)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "happy" {
		t.Fatalf("bytes %q: %v", b, e)
	}
}
func TestRecoveryUnknownAndFutureSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(path, []byte(`{"schema":1,"version":0,"jobs":[{"id":"interrupted","status":"running"}]}`), 0600)
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	s, _ := g.Snapshot(owner)
	if s.Jobs[0].Status != "unknown" {
		t.Fatal(s.Jobs)
	}
	g.Close()
	os.WriteFile(path, []byte(`{"schema":99}`), 0600)
	_, e = Open(path)
	if e == nil {
		t.Fatal("future schema accepted")
	}
}
func TestRevokedPermissionAndDisabledService(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	p, _ := g.Preview(owner, s)
	viewer := owner
	viewer.Role = "viewer"
	_, e := g.Execute(viewer, p.ID, "revoked")
	code(t, e, "forbidden")
	g.Execute(owner, p.ID, "start")
	s.Enabled = false
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p.ID, "stop")
	if e != nil {
		t.Fatal(e)
	}
	c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond)
	if e == nil {
		c.Close()
		t.Fatal("disabled listener still accepts")
	}
}

func TestRetryOriginalPlanAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, _ := Open(path)
	s := spec(t)
	p, _ := g.Preview(owner, s)
	j, e := g.Execute(owner, p.ID, "durable-key")
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	got, e := g.Execute(owner, p.ID, "durable-key")
	if e != nil || got.ID != j.ID {
		t.Fatalf("retry %v %v", got, e)
	}
}
func TestPartialRuntimeDoesNotClaimAppliedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, _ := Open(path)
	s := spec(t)
	p, _ := g.Preview(owner, s)
	g.Execute(owner, p.ID, "initial")
	g.Close()
	occupied, e := net.Listen("tcp4", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	other := spec(t)
	other.Name = "disabled"
	other.Enabled = false
	p, _ = g.Preview(owner, other)
	if _, e = g.Execute(owner, p.ID, "other"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(owner)
	if state.Runtime[s.Name] != "failed" || state.AppliedVersion == state.Version {
		t.Fatal("false convergence", state)
	}
}
func TestStoreExclusiveAndMigrationSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := Open(path); e == nil {
		other.Close()
		t.Fatal("second writer allowed")
	}
	g.Close()
	os.WriteFile(path, []byte(`{"schema":1,"version":0,"services":[],"jobs":[],"audit":[]}`), 0600)
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if _, e = os.Stat(path + ".v1.backup"); e != nil {
		t.Fatal(e)
	}
	s := spec(t)
	p, _ := g.Preview(owner, s)
	g.Execute(owner, p.ID, "snap")
	state, _ := g.Snapshot(owner)
	if state.Schema != 2 || len(state.Snapshots) != 1 || state.Snapshots[0].Version != 0 {
		t.Fatal("missing migrated snapshot", state)
	}
}

func TestInterruptedMigrationReusesOnlyIdenticalBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := []byte(`{"schema":1,"version":0,"services":[],"jobs":[],"audit":[]}`)
	os.WriteFile(path, old, 0600)
	os.WriteFile(path+".v1.backup", old, 0600)
	g, e := Open(path)
	if e != nil {
		t.Fatalf("interrupted migration cannot resume: %v", e)
	}
	g.Close()
	os.WriteFile(path, old, 0600)
	os.WriteFile(path+".v1.backup", []byte("different"), 0600)
	g, e = Open(path)
	if e == nil {
		g.Close()
		t.Fatal("different migration backup accepted")
	}
}

func TestDisableReleasesForwardWorkers(t *testing.T) {
	up, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			accepted <- c
		}
	}()
	g := openTest(t)
	s := Spec{Name: "quiet", Listen: freeAddress(t), Target: up.Addr().String(), Enabled: true}
	p, _ := g.Preview(owner, s)
	probe := <-accepted
	probe.Close()
	g.Execute(owner, p.ID, "quiet-start")
	client, e := net.DialTimeout("tcp", s.Listen, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	old := g.forwards[s.Name]
	s.Enabled = false
	p, _ = g.Preview(owner, s)
	g.Execute(owner, p.ID, "quiet-stop")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		old.mu.Lock()
		n := len(old.conns)
		old.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("disabled forward retains blocked worker/upstream")
}
