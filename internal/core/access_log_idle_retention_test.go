package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAccessLogIdleRetentionDoesNotCopySnapshot(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	// Drive deterministic ticks without a background goroutine: production uses
	// this same flush on every wake, including disabled capture with retained rows.
	s := &accessLogStore{
		now:   func() time.Time { return now },
		queue: make(chan accessLogQueued, 128),
		data: accessLogDisk{
			Policy:   AccessLogPolicy{RetentionHours: 1, MaxEntries: 4096},
			Events:   make([]accessLogRow, 4096),
			Receipts: make([]accessLogRecordedReceipt, 64),
		},
	}
	for i := range s.data.Events {
		s.data.Events[i].At = now.Add(-time.Minute)
	}
	s.write = func([]byte) error {
		t.Fatal("idle tick tried to rewrite the retained log")
		return nil
	}
	if count := testing.AllocsPerRun(10, func() {
		if err := s.flush(); err != nil {
			t.Fatal(err)
		}
	}); count != 0 {
		t.Fatalf("idle tick allocated %.0f objects for an unchanged retained log", count)
	}

	// A wall clock can move backward. Even a row in the middle of capture
	// order must expire while the log is disabled and no new traffic arrives.
	s.data.Events[2048].At = now.Add(-2 * time.Hour)
	var durable accessLogDisk
	s.write = func(raw []byte) error { return json.Unmarshal(raw, &durable) }
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	if durable.Pruned != 1 || len(durable.Events) != 4095 || len(durable.Receipts) != 64 {
		t.Fatalf("idle expiration was not persisted: pruned=%d, events=%d, receipts=%d", durable.Pruned, len(durable.Events), len(durable.Receipts))
	}
}
