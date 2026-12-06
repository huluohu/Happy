package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFRPPeerSnapshotsFailClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := OpenFRPPeerStatusRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	now := time.Now()
	for role, state := range map[string]string{"relay": "running", "connector": "revoked", "visitor": "probe-match"} {
		if err := PublishFRPPeerStatus(root, role, state, now); err != nil {
			t.Fatal(err)
		}
	}
	if got := ReadFRPPeerStatus(root, now); got != (FRPPeerStatus{true, "running", "revoked", "probe-match"}) {
		t.Fatalf("fresh result: %+v", got)
	}
	if got := ReadFRPPeerStatus(root, now.Add(4*time.Second)); got != (FRPPeerStatus{true, "unknown", "revoked", "unknown"}) {
		t.Fatalf("stale success must disappear: %+v", got)
	}
	if got := ReadFRPPeerStatus(root, now.Add(-time.Nanosecond)); got != (FRPPeerStatus{true, "unknown", "unknown", "unknown"}) {
		t.Fatalf("future data: %+v", got)
	}
	if got := ReadFRPPeerStatus(root, now.Add(24*time.Hour)); got.Connector != "unknown" {
		t.Fatalf("stale terminal data: %+v", got)
	}
	if err := PublishFRPPeerStatus(root, "relay", "probe-match", now); err == nil {
		t.Fatal("relay cannot prove a visitor request")
	}
	for _, name := range []string{"visitor.status", "relay.status"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("connector.status", filepath.Join(dir, "visitor.status")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "connector.status"), filepath.Join(dir, "relay.status")); err != nil {
		t.Fatal(err)
	}
	if got := ReadFRPPeerStatus(root, now); got != (FRPPeerStatus{true, "unknown", "unknown", "unknown"}) {
		t.Fatalf("symlink and hardlink must be ignored: %+v", got)
	}
}
