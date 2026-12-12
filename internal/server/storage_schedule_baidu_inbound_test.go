package server

import (
	"context"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type inboundReceiptSource struct {
	ctx     context.Context
	revoked bool
}

func (f *inboundReceiptSource) Context() context.Context { return f.ctx }
func (f *inboundReceiptSource) Name() string             { return "/approved" }
func (f *inboundReceiptSource) Active() bool             { return !f.revoked && f.ctx.Err() == nil }
func (f *inboundReceiptSource) Revoke()                  { f.revoked = true }

func TestBaiduInboundTerminalReceipts(t *testing.T) {
	for _, mode := range []string{"expired", "owner retired", "uncertain during stop", "partial during stop"} {
		t.Run(mode, func(t *testing.T) {
			s := enrolledFixture(t)
			intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
			login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
			if login.Code != 200 {
				t.Fatal("owner login failed", login.Code)
			}
			cookie := login.Result().Cookies()[0]
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			source := &inboundReceiptSource{ctx: ctx}
			job := &storageScheduleJob{provider: "baidu", owner: s.sessions[cookie.Value].principal, source: source,
				cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "waiting", Active: true}}
			s.storageScheduleInterval = time.Millisecond
			rounds := 0
			want, total := "stopped", 3
			s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
				rounds++
				if rounds == 1 {
					return storageScheduleStatus{Copied: 3}, nil
				}
				if rounds != 2 {
					t.Fatal("automatic retry after terminal condition")
				}
				switch mode {
				case "expired":
					want = "auth-failed"
					return storageScheduleStatus{}, cloudstorage.ErrBaiduGrant
				case "owner retired":
					s.mu.Lock()
					delete(s.sessions, cookie.Value)
					s.mu.Unlock()
					return storageScheduleStatus{}, cloudstorage.ErrScope
				case "uncertain during stop":
					cancel()
					want = "check-local"
					return storageScheduleStatus{}, errStorageScheduleWrite
				default:
					cancel()
					total++
					return storageScheduleStatus{Copied: 1}, cloudstorage.ErrScope
				}
			})
			got := job.status
			if rounds != 2 || got.Active || got.Next != nil || got.State != want || got.TotalCopied != total ||
				source.revoked != (mode == "expired") || job.source != nil {
				t.Fatalf("terminal status lost confirmed copies or left a retry: %+v, calls=%d", got, rounds)
			}
		})
	}
}
