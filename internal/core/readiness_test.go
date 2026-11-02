package core

import (
	"path/filepath"
	"testing"
)

func TestManagementReadinessDeniesBootstrapWriteFenceAndClosed(t *testing.T) {
	g, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if !g.ManagementReady() {
		t.Fatal("new local instance not ready")
	}
	g.mu.Lock()
	g.state.WriteBlocked = true
	g.mu.Unlock()
	if g.ManagementReady() {
		t.Fatal("fenced bootstrap reported ready")
	}
	g.mu.Lock()
	g.state.WriteBlocked = false
	g.identityRequired = true
	g.mu.Unlock()
	if g.ManagementReady() {
		t.Fatal("missing required identity reported ready")
	}
	g.Close()
	if g.ManagementReady() {
		t.Fatal("closed reported ready")
	}
}
