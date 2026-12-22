package server

import (
	"context"
	"testing"
	"time"
)

type windowTestSource struct {
	parent context.Context
	grant  time.Time
}

func (s windowTestSource) Context() context.Context { return s.parent }
func (s windowTestSource) Deadline() time.Time      { return s.grant }
func (s windowTestSource) Name() string             { return "owned" }
func (s windowTestSource) Active() bool             { return s.parent.Err() == nil }

func TestStorageScheduleWindow(t *testing.T) {
	for _, provider := range []string{"baidu", "baidu-upload", "baidu-pair", "alipan-pair", "115-open", "115-reference", "onedrive", "115-pair", "quark-owned-outbound", "115-upload", "alipan-upload"} {
		t.Run(provider, func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				grant, parent time.Duration
			}{
				{"grant", time.Minute, 2 * time.Hour}, {"parent", time.Hour, 2 * time.Minute}, {"cap", time.Hour, 2 * time.Hour}, {"expired", -time.Second, time.Hour},
			} {
				t.Run(tc.name, func(t *testing.T) {
					now := time.Now()
					parent, done := context.WithDeadline(t.Context(), now.Add(tc.parent))
					defer done()
					source := windowTestSource{parent, now.Add(tc.grant)}
					ctx, cancel, receipt := newStorageScheduleWindow(source, provider)
					defer cancel()
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Fatal("worker lost its deadline")
					}
					if tc.name == "cap" {
						if deadline.Before(now.Add(30*time.Minute)) || deadline.After(time.Now().Add(30*time.Minute)) {
							t.Fatal("wrong local cap")
						}
					} else if !deadline.Equal(now.Add(min(tc.grant, tc.parent))) {
						t.Fatal("worker deadline differs from earliest bound")
					}
					if tc.name == "expired" && ctx.Err() == nil {
						t.Fatal("expired lease remained active")
					}
					switch provider {
					case "baidu", "baidu-upload", "baidu-pair", "alipan-pair", "alipan-upload", "115-open":
						if receipt == nil || !receipt.Equal(deadline) {
							t.Fatal("receipt must match the worker")
						}
					default:
						if receipt != nil {
							t.Fatal("unrelated schedule gained a new field")
						}
					}
					done()
					if ctx.Err() == nil {
						t.Fatal("source cancellation did not stop worker")
					}
				})
			}
		})
	}
}
