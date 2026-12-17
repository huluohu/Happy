package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func accessTestStore(t *testing.T) *accessLogStore {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("access log custody unavailable until native Windows ACL support is qualified")
	}
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := openAccessLog(filepath.Join(d, "access.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.close)
	return s
}
func TestAccessLogDefaultOffRotationAndRestart(t *testing.T) {
	s := accessTestStore(t)
	s.capture("alpha", "GET", 200, time.Millisecond)
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	if len(s.data.Events) != 0 {
		t.Fatal("default collected")
	}
	if _, e := os.Stat(s.path); !os.IsNotExist(e) {
		t.Fatal("default wrote storage", e)
	}
	p := AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}
	if e := s.applyPolicy(p, AccessLogReceipt{ID: NewID(), PlanID: NewID(), Status: "succeeded", Version: 1}); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 20; i++ {
		s.capture("alpha", "GET", 200, time.Millisecond)
	}
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	if len(s.data.Events) != 16 || s.data.Pruned != 4 {
		t.Fatal(len(s.data.Events), s.data.Pruned)
	}
	s.close()
	reopened, e := openAccessLog(s.path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.close()
	if len(reopened.data.Events) != 16 || reopened.data.Version != 1 {
		t.Fatal(reopened.data)
	}
	raw, e := os.ReadFile(s.path)
	if e != nil || len(raw) > accessLogMaxBytes {
		t.Fatal(e, len(raw))
	}
}
func TestAccessLogExpiredQueuedPolicyAndUnsafeData(t *testing.T) {
	s := accessTestStore(t)
	snapshot := func() accessLogDisk {
		s.mu.Lock()
		defer s.mu.Unlock()
		return copyAccessDisk(s.data)
	}
	p := AccessLogPolicy{Enabled: true, RetentionHours: 1, MaxEntries: 16}
	if e := s.applyPolicy(p, AccessLogReceipt{Version: 1}); e != nil {
		t.Fatal(e)
	}
	// Queue a capture inside the real disabled-policy write, before the
	// generation changes and while the ticker cannot drain the old queue.
	var queued int
	var capturedVersion uint64
	s.mu.Lock()
	write := s.write
	s.write = func(raw []byte) error {
		s.write = write
		capturedVersion = s.captureVersion.Load()
		s.capture("alpha", "GET", 200, time.Second)
		queued = len(s.queue)
		return write(raw)
	}
	s.mu.Unlock()
	p.Enabled = false
	if e := s.applyPolicy(p, AccessLogReceipt{Version: 2}); e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	oldGeneration, oldQueued := capturedVersion, queued
	s.mu.Unlock()
	if oldGeneration != 1 || oldQueued != 1 {
		t.Fatalf("expected one old-policy capture, got generation %d, queue %d", oldGeneration, oldQueued)
	}
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	if len(snapshot().Events) != 0 {
		t.Fatal("stale queue persisted")
	}
	p.Enabled = true
	if e := s.applyPolicy(p, AccessLogReceipt{Version: 3}); e != nil {
		t.Fatal(e)
	}
	s.capture("alpha", "X-SYNTHETIC_SECRET", 200, time.Second)
	s.capture("../SYNTHETIC_SECRET", "GET", 200, time.Second)
	s.capture("alpha", "GET", 200, time.Second)
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	retained := snapshot()
	if len(retained.Events) != 2 || retained.Events[0].Service != "alpha" || retained.Events[0].Method != "OTHER" ||
		retained.Events[1].Service != "alpha" || retained.Events[1].Method != "GET" {
		t.Fatal("known input was lost or unsafe method was not normalized")
	}
	raw, _ := json.Marshal(retained)
	if strings.Contains(string(raw), "SYNTHETIC_SECRET") {
		t.Fatal("unsafe input persisted")
	}
	expiry := time.Now().Add(2 * time.Hour)
	s.mu.Lock()
	s.now = func() time.Time { return expiry }
	s.mu.Unlock()
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	if len(snapshot().Events) != 0 {
		t.Fatal("expired retained")
	}
}
func TestAccessLogCorruptAndUnsafeStorageFailClosed(t *testing.T) {
	s := accessTestStore(t)
	p := AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}
	if e := s.applyPolicy(p, AccessLogReceipt{Version: 1}); e != nil {
		t.Fatal(e)
	}
	s.close()
	if e := os.WriteFile(s.path, []byte(`{"schema":99}`), 0600); e != nil {
		t.Fatal(e)
	}
	bad, e := openAccessLog(s.path)
	if e != nil {
		t.Fatal(e)
	}
	defer bad.close()
	if !bad.blocked {
		t.Fatal("corruption reset")
	}
	if e = bad.applyPolicy(p, AccessLogReceipt{Version: 2}); e == nil {
		t.Fatal("corrupt overwrite")
	}
	b, _ := os.ReadFile(s.path)
	if string(b) != `{"schema":99}` {
		t.Fatal("damaged evidence lost")
	}
	if e = os.Remove(s.path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("outside", s.path); e != nil {
		t.Fatal(e)
	}
	link, e := openAccessLog(s.path)
	if e != nil {
		t.Fatal(e)
	}
	defer link.close()
	if !link.blocked {
		t.Fatal("symlink trusted")
	}
}
func TestAccessLogQueueOverflowAndConcurrentClose(t *testing.T) {
	s := accessTestStore(t)
	if e := s.applyPolicy(AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 4096}, AccessLogReceipt{Version: 1}); e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	for i := 0; i < 200; i++ {
		s.capture("alpha", "GET", 200, time.Millisecond)
	}
	if len(s.queue) != 128 || s.dropped.Load() != 72 {
		t.Fatal(len(s.queue), s.dropped.Load())
	}
	s.mu.Unlock()
	if e := s.flush(); e != nil {
		t.Fatal(e)
	}
	s.close()
	if s.captureVersion.Load() != 0 {
		t.Fatal("closed store still advertises capture")
	}
}
func TestAccessLogReplacedParentPermissionsFenceWrites(t *testing.T) {
	s := accessTestStore(t)
	if e := s.applyPolicy(AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}, AccessLogReceipt{Version: 1}); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Dir(s.path), 0777); e != nil {
		t.Fatal(e)
	}
	defer os.Chmod(filepath.Dir(s.path), 0700)
	s.capture("alpha", "GET", 200, time.Millisecond)
	if e := s.flush(); e == nil {
		t.Fatal("unsafe parent accepted after opening")
	}
}

func TestAccessLogRuntimeDamagePreservesEvidence(t *testing.T) {
	s := accessTestStore(t)
	if e := s.applyPolicy(AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}, AccessLogReceipt{Version: 1}); e != nil {
		t.Fatal(e)
	}
	damaged := []byte("SYNTHETIC_TRUNCATED_ACCESS_SNAPSHOT")
	if e := os.WriteFile(s.path, damaged, 0600); e != nil {
		t.Fatal(e)
	}
	s.capture("alpha", "GET", 200, time.Millisecond)
	if e := s.flush(); e == nil {
		t.Fatal("runtime damage overwritten")
	}
	raw, _ := os.ReadFile(s.path)
	if string(raw) != string(damaged) {
		t.Fatal("evidence not preserved")
	}
}
