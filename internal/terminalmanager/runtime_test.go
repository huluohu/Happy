//go:build linux

package terminalmanager

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

func TestPTYFixedProfileEchoAndClose(t *testing.T) {
	m, e := New([]Profile{{Name: "echo", Executable: "/usr/bin/cat", Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second * 3, OutputBytes: 65536, InputBytes: 65536})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*2)
	defer cancel()
	s, e := m.Start(ctx, "echo", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Input([]byte("owned-terminal-echo\n")); e != nil {
		t.Fatal(e)
	}
	var out []byte
	for !bytes.Contains(out, []byte("owned-terminal-echo")) {
		b, e := s.Read(ctx)
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, b...)
	}
	if e = s.Resize(30, 100); e != nil {
		t.Fatal(e)
	}
	s.Close()
	if !s.Exited() {
		t.Fatal("Close did not join")
	}
	if e = s.Input([]byte("late")); e == nil {
		t.Fatal("late input accepted")
	}
}
func TestPTYRejectsRuntimeProfileInjection(t *testing.T) {
	for _, p := range []Profile{{Name: "x", Executable: "cat", Directory: terminalPrivateDir(t)}, {Name: "x", Executable: "/usr/bin/cat", Directory: "relative"}} {
		if m, e := New([]Profile{p}, Limits{}); e == nil {
			m.Close()
			t.Fatal("invalid profile accepted")
		}
	}
	m, e := New([]Profile{{Name: "echo", Executable: "/usr/bin/cat", Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second, OutputBytes: 4096, InputBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.Start(context.Background(), "/bin/sh", 24, 80); e == nil {
		t.Fatal("arbitrary command accepted")
	}
	_ = os.Getuid()
}

func TestPTYCloseDropsBufferedOutputAndJoinsPump(t *testing.T) {
	m, e := New([]Profile{{Name: "echo", Executable: "/usr/bin/cat", Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second, InputBytes: 4096, OutputBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, e := m.Start(context.Background(), "echo", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Input([]byte("owned-sensitive-terminal-output\n")); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for len(s.output) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(s.output) == 0 {
		t.Fatal("no actual buffered PTY output")
	}
	s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if b, e := s.Read(ctx); e == nil || len(b) > 0 {
		t.Fatal("output exposed after closed authority")
	}
}
func TestPTYDeadlineCapacityAndInputLimit(t *testing.T) {
	m, e := New([]Profile{{Name: "wait", Executable: "/usr/bin/sleep", Args: []string{"30"}, Directory: terminalPrivateDir(t)}}, Limits{Duration: 100 * time.Millisecond, InputBytes: 4, OutputBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	a, e := m.Start(context.Background(), "wait", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	b, e := m.Start(context.Background(), "wait", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Start(context.Background(), "wait", 24, 80); e != ErrLimit {
		t.Fatal("third live session", e)
	}
	if e = a.Input([]byte("12345")); e != ErrLimit {
		t.Fatal("input budget", e)
	}
	select {
	case <-a.done:
	case <-time.After(time.Second):
		t.Fatal("input overflow did not terminate")
	}
	select {
	case <-b.done:
	case <-time.After(time.Second):
		t.Fatal("duration did not terminate")
	}
}

func TestPTYProfileExecutableReplacementCannotChangeApprovedProgram(t *testing.T) {
	dir := terminalPrivateDir(t)
	path := dir + "/command"
	if e := os.Symlink("/usr/bin/tr", path); e != nil {
		t.Fatal(e)
	}
	m, e := New([]Profile{{Name: "echo", Executable: path, Args: []string{"a-z", "A-Z"}, Directory: dir}}, Limits{Duration: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("/usr/bin/false", path); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	s, e := m.Start(ctx, "echo", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Input([]byte("pinned-original-program\n")); e != nil {
		t.Fatal(e)
	}
	var output []byte
	for !bytes.Contains(output, []byte("PINNED-ORIGINAL-PROGRAM")) {
		b, e := s.Read(ctx)
		if e != nil {
			t.Fatal("approved original command replaced", e)
		}
		output = append(output, b...)
	}
}

func TestPTYOutputFloodStopsWithoutReader(t *testing.T) {
	m, e := New([]Profile{{Name: "output", Executable: "/usr/bin/yes", Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second, OutputBytes: 2048, InputBytes: 4096})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, e := m.Start(context.Background(), "output", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("output flood not stopped")
	}
}
func TestPTYConcurrentManagerCloseJoinsAll(t *testing.T) {
	m, e := New([]Profile{{Name: "wait", Executable: "/usr/bin/sleep", Args: []string{"30"}, Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	a, e := m.Start(context.Background(), "wait", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	b, e := m.Start(context.Background(), "wait", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{}, 4)
	for i := 0; i < 4; i++ {
		go func() { m.Close(); done <- struct{}{} }()
	}
	for i := 0; i < 4; i++ {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("Close not joined")
		}
	}
	if !a.Exited() || !b.Exited() {
		t.Fatal("process survived")
	}
	if _, e = m.Start(context.Background(), "wait", 24, 80); e != ErrClosed {
		t.Fatal("closed manager accepted")
	}
}

func TestPTYProfilesExposeOnlyProgramDigestAndDetachedName(t *testing.T) {
	m, e := New([]Profile{{Name: "echo", Executable: "/usr/bin/cat", Directory: terminalPrivateDir(t)}}, Limits{})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	v := m.Profiles()
	if len(v) != 1 || v[0].Name != "echo" || len(v[0].ProgramSHA256) != 64 {
		t.Fatal("missing pinned program identity", v)
	}
	v[0].Name = "changed"
	if m.Profiles()[0].Name != "echo" {
		t.Fatal("mutable profile authority")
	}
}

func TestPTYNaturalExitPreservesFinalOutputUntilExplicitClose(t *testing.T) {
	m, e := New([]Profile{{Name: "report", Executable: "/usr/bin/printf", Args: []string{"owned-final-report\n"}, Directory: terminalPrivateDir(t)}}, Limits{Duration: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, e := m.Start(context.Background(), "report", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("finite program did not exit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var output []byte
	for {
		b, e := s.Read(ctx)
		output = append(output, b...)
		if e != nil {
			break
		}
	}
	if !bytes.Contains(output, []byte("owned-final-report")) {
		t.Fatalf("lost normal final output %q", output)
	}
	s.Close()
	if b, e := s.Read(ctx); e == nil || len(b) > 0 {
		t.Fatal("explicit close retained output")
	}
}

func terminalPrivateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir() + "/private"
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}

func TestPTYRejectsDirectoryPermissionsChangedAfterApproval(t *testing.T) {
	dir := terminalPrivateDir(t)
	m, e := New([]Profile{{Name: "echo", Executable: "/usr/bin/cat", Directory: dir}}, Limits{})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if s, e := m.Start(context.Background(), "echo", 24, 80); e == nil {
		s.Close()
		t.Fatal("changed private directory admitted")
	}
}
