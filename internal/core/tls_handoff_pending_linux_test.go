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

// An expired second grant remains closed after a cold reopen even if the
// observed wall clock could otherwise put its recorded deadline in the future.
func TestCertificateCatchUpSecondGenerationClosurePersistsWithoutChangingFirst(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "scope")
	raw := []byte("synthetic owned two-generation certificate scope")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	a, b, c := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	open := func() (*handoffScope, *os.File) {
		t.Helper()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		scope := &handoffScope{cfg: handoffProfile{
			Version: 3, Previous: a, Next: b, SiteOrigin: "https://owned.test:18080", GuardDirectory: dir,
		}, source: source, digest: sha256.Sum256(raw), guard: root, generation: 1}
		handle, err := scope.lock()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = handle.Close() })
		return scope, handle
	}
	first, handle := open()
	if err := first.storePending(handle, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := first.spendPending(handle); err != nil {
		t.Fatal(err)
	}
	second := *first
	second.generation, second.cfg.Previous, second.cfg.Next = 2, b, c
	expired := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	if err := second.storePending(handle, expired); err != nil {
		t.Fatal(err)
	}
	pending, err := second.pendingRecord()
	if err != nil || pending.Before != b || pending.After != c || pending.Closed {
		t.Fatalf("wrong second permission: %+v: %v", pending, err)
	}
	if err := second.spendPending(handle); err == nil {
		t.Fatal("expired second generation was spent")
	}
	if err := second.closeExpiredPending(handle, pending); err != nil {
		t.Fatal(err)
	}
	if err := handle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.guard.Close(); err != nil {
		t.Fatal(err)
	}

	first, handle = open()
	spent, err := first.record()
	if err != nil || spent.Before != a || spent.After != b {
		t.Fatalf("second closure altered the first dispatch fence: %+v: %v", spent, err)
	}
	second = *first
	second.generation, second.cfg.Previous, second.cfg.Next = 2, b, c
	pending, err = second.pendingRecord()
	if err != nil || pending.Before != b || pending.After != c || !pending.Closed || !catchUpOpenAt(pending.Until, expired.Add(-time.Second)) {
		t.Fatalf("second closure or original deadline lost after reopen: %+v: %v", pending, err)
	}
	if err := second.storePending(handle, time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatal("cold restart extended a closed grant")
	}
	if err := second.spendPending(handle); err == nil {
		t.Fatal("closed grant spent after restart")
	}
	if spent, err := second.record(); err != nil || spent.After != "" {
		t.Fatalf("expired generation manufactured a dispatch fence: %+v: %v", spent, err)
	}
}
