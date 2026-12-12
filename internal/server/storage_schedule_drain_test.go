package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestBaiduPairStopWaitsForWorkerDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	active, stop := context.WithCancel(ctx)
	defer stop()
	drained := make(chan struct{})
	s := Server{storageSchedule: &storageScheduleJob{
		provider: baiduPairSchedule,
		owner:    core.Principal{Session: "owner-fixture"},
		status:   storageScheduleStatus{State: "stopped"},
		done:     drained,
		cancel:   stop,
	}}
	if !s.stopStorageSchedule(ctx, "different-session", baiduPairSchedule) {
		t.Fatal("another session unexpectedly acquired the wait")
	}
	if active.Err() != nil {
		t.Fatal("another session canceled the worker")
	}
	result := make(chan bool, 1)
	go func() { result <- s.stopStorageSchedule(ctx, "owner-fixture", baiduPairSchedule) }()
	select {
	case <-result:
		t.Fatal("stop acknowledged before the exact worker released its storage references")
	case <-active.Done():
		if ctx.Err() != nil {
			t.Fatal("the exact worker was never canceled")
		}
	}
	select {
	case <-result:
		t.Fatal("stop acknowledged with the drain still open")
	default:
	}
	close(drained)
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("stop refused a fully drained worker")
		}
	case <-ctx.Done():
		t.Fatal("stop ignored completed drain")
	}
}

type baiduDrainSource struct{ lease context.Context }

func (b baiduDrainSource) Context() context.Context { return b.lease }
func (b baiduDrainSource) Name() string             { return "fixture" }
func (b baiduDrainSource) Active() bool             { return b.lease.Err() == nil }

type baiduDrainProvider struct {
	regionalRouteFixture
	onDisconnect func(string)
	refuse       bool
}

func (f *baiduDrainProvider) DisconnectBaiduReviewed(session, revision string) bool {
	if f.refuse || revision != strings.Repeat("a", 64) {
		return false
	}
	f.onDisconnect(session)
	return true
}

// Use the existing owner endpoint, including its TLS, session and body gates.
// The deterministic provider callback controls the lease transition without
// a network connection. No credentials or hosted requests are involved.
func baiduDisconnectFixture(t *testing.T) (*Server, core.Principal, func(context.Context, func(string)) int) {
	t.Helper()
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal("owner login failed", login.Code)
	}
	owner := login.Result().Cookies()[0]
	p := s.sessions[owner.Value].principal
	s.requireTLS, s.origin = true, "https://127.0.0.1:16666"
	f := &baiduDrainProvider{}
	s.regionalStorage = map[string]regionalStorageProvider{"baidu": f}
	return s, p, func(ctx context.Context, disconnect func(string)) int {
		f.onDisconnect = disconnect
		body := `{"revision":"` + strings.Repeat("a", 64) + `"}`
		r := httptest.NewRequestWithContext(ctx, "POST", s.origin+regionalPrefix+"baidu/disconnect", strings.NewReader(body))
		r.AddCookie(owner)
		r.Header.Set("X-Happy-Session", s.sessionStamp(p))
		r.Header.Set("Origin", s.origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code == 409 {
			want := "baidu_disconnect_draining"
			if f.refuse {
				want = "baidu_disconnect_review_required"
			}
			if !strings.Contains(w.Body.String(), want) {
				t.Error("wrong revocation receipt", w.Body.String())
			}
		}
		return w.Code
	}
}

func TestBaiduDisconnectDrain(t *testing.T) {
	s, owner, disconnect := baiduDisconnectFixture(t)
	for _, provider := range []string{"baidu", baiduUploadSchedule, baiduPairSchedule} {
		t.Run(provider, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			lease, revoke := context.WithCancel(ctx)
			defer revoke()
			worker, stop := context.WithCancel(ctx)
			defer stop()
			j := &storageScheduleJob{provider: provider, owner: owner, source: baiduDrainSource{lease},
				cancel: stop, done: make(chan struct{}), status: storageScheduleStatus{State: "stopped", TotalCopied: 1}}
			s.storageSchedule = j
			result := make(chan int, 1)
			go func() {
				result <- disconnect(ctx, func(session string) {
					if session != owner.Session {
						t.Error("wrong connection owner")
					}
					revoke()
				})
			}()
			select {
			case <-result:
				t.Fatal("retired status is not a drain receipt")
			case <-worker.Done():
				if ctx.Err() != nil {
					t.Fatal("worker was not canceled")
				}
			}
			if !s.storageScheduleMu.TryLock() {
				t.Fatal("held global admission while waiting for drain")
			}
			s.storageScheduleMu.Unlock()
			select {
			case <-result:
				t.Fatal("stop acknowledged before release")
			default:
			}
			close(j.done)
			if <-result != 200 || j.status.TotalCopied != 1 || s.storageSchedule != j {
				t.Fatal("missing drain receipt or previous effects discarded")
			}
		})
	}
}

func TestBaiduDisconnectDoesNotFollowReplacement(t *testing.T) {
	s, owner, disconnect := baiduDisconnectFixture(t)
	for _, mode := range []string{"new-lease", "admitted-before-revoke", "different-provider", "different-session", "different-epoch", "undrained", "live-original"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lease, revoke := context.WithCancel(t.Context())
			defer revoke()
			worker, stop := context.WithCancel(t.Context())
			defer stop()
			j := &storageScheduleJob{provider: baiduUploadSchedule, owner: owner, source: baiduDrainSource{lease},
				cancel: stop, done: make(chan struct{}), status: storageScheduleStatus{Active: true}}
			s.storageSchedule = j
			switch mode {
			case "different-provider":
				j.provider = "onedrive"
			case "different-session":
				j.owner.Session = "other"
			case "different-epoch":
				j.owner.IdentityEpoch = "different"
			case "new-lease", "admitted-before-revoke":
				s.storageSchedule = nil
			}
			var called int
			code := disconnect(ctx, func(session string) {
				called++
				if session != owner.Session || !s.storageScheduleMu.TryLock() {
					t.Fatal("wrong owner or provider called with global lock")
				}
				defer s.storageScheduleMu.Unlock()
				if mode == "new-lease" || mode == "admitted-before-revoke" {
					s.storageSchedule = j
				}
				if mode == "admitted-before-revoke" || mode == "undrained" {
					revoke()
				}
				cancel() // The request can end immediately after the provider mutation.
			})
			want := 200
			if mode == "admitted-before-revoke" || mode == "undrained" || mode == "live-original" {
				want = 409
			}
			if called != 1 || code != want || (worker.Err() != nil) != (mode == "undrained") {
				t.Fatalf("calls=%d status=%d canceled=%t", called, code, worker.Err() != nil)
			}
		})
	}
}

func TestBaiduRefusedDisconnectDoesNotDrain(t *testing.T) {
	s, owner, disconnect := baiduDisconnectFixture(t)
	s.regionalStorage["baidu"].(*baiduDrainProvider).refuse = true
	worker, cancel := context.WithCancel(t.Context())
	defer cancel()
	lease, revoke := context.WithCancel(t.Context())
	revoke()
	j := &storageScheduleJob{provider: baiduPairSchedule, owner: owner, source: baiduDrainSource{lease},
		cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "stopped", TotalImported: 1}}
	s.storageSchedule = j
	if disconnect(t.Context(), func(string) { t.Fatal("stale revision reached provider mutation") }) != 409 ||
		worker.Err() != nil || s.storageSchedule != j || j.status.TotalImported != 1 {
		t.Fatal("a refused disconnect must not touch even a previously retired run")
	}
}
