//go:build linux

package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagedHandoffPendingAndSpentAreDistinct(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handle, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	before, after := strings.Repeat("1", 64), strings.Repeat("2", 64)
	src := filepath.Join(dir, "scope")
	raw := []byte("synthetic pinned scope")
	if err := os.WriteFile(src, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scope := &handoffScope{cfg: handoffProfile{Version: 3, Previous: before, Next: after, SiteOrigin: "https://owned.test:18080", GuardDirectory: dir}, source: src, digest: sha256.Sum256(raw), guard: root, generation: 1}
	if err := scope.storePending(handle, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	p, err := scope.pendingRecord()
	if err != nil || p.Before != before || p.After != after {
		t.Fatalf("pending not exact: %+v %v", p, err)
	}
	if j, _ := scope.record(); j.After != "" {
		t.Fatal("queue was incorrectly spent")
	}
	if err = scope.spendPending(handle); err != nil {
		t.Fatal(err)
	}
	if p, err = scope.pendingRecord(); err != nil || p.After != "" {
		t.Fatal("spent queue could be redispatched")
	}
	if j, _ := scope.record(); j.After != after {
		t.Fatal("dispatch has no durable fence")
	}
	if err := scope.spendPending(handle); err == nil {
		t.Fatal("attempt was spent twice")
	}
}

func TestCertificateCatchUpCannotOutliveItsApprovedPreviousLeaf(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	before, current, permission := now.Add(time.Hour), now.Add(6*time.Hour), now.Add(24*time.Hour)
	cutoff := catchUpDeadline(before, current, permission)
	if !cutoff.Equal(before) {
		t.Fatal("previous trusted certificate did not cap the catch-up")
	}
	raw := cutoff.Format(time.RFC3339Nano)
	for _, tc := range []struct {
		now   time.Time
		stamp string
		want  bool
	}{
		{before.Add(-time.Second), raw, true},
		{before, raw, false}, {before.Add(time.Second), raw, false},
		{now, "", false}, {now, "unknown", false},
		{now, "2026-12-08T02:00:00+01:00", false},
	} {
		if catchUpOpenAt(tc.stamp, tc.now) != tc.want {
			t.Fatalf("incorrect result for %q at %s", tc.stamp, tc.now)
		}
	}
	if !catchUpDeadline(before, current, time.Time{}).IsZero() {
		t.Fatal("unknown approval was allowed")
	}
}
