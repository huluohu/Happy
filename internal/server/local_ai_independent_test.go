package server

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/localai"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIndependentAIPreCanceledHTTPMustNotAdmit(t *testing.T) {
	// This tests HTTP admission before inference. A real owned loopback
	// transport lets us detect dispatch without requiring model assets.
	var contacts atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer provider.Close()
	port, err := strconv.Atoi(provider.URL[strings.LastIndexByte(provider.URL, ':')+1:])
	if err != nil {
		t.Fatal(err)
	}
	runner, e := localai.OpenLoopback(port, "owned-fixture:latest", false)
	if e != nil {
		t.Fatal(e)
	}
	defer runner.Close(context.Background())
	s := enrolledFixtureOptions(t, core.OpenOptions{LocalAI: runner})
	cookie := namedProfileLogin(t, s, "fixture-owner")
	s.mu.Lock()
	p := s.sessions[cookie.Value].principal
	s.mu.Unlock()
	plan, e := s.gateway.PreviewLocalAI(p, core.LocalAIDraft{Question: "What is 2+3?", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"planId": plan.ID, "key": "independent-precancel-001", "confirm": true})
	req := httptest.NewRequest("POST", "/api/assistant/local/execute", strings.NewReader(string(raw)))
	req.Host = "127.0.0.1:16666"
	req.Header.Set("Origin", "http://127.0.0.1:16666")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 408 {
		t.Errorf("pre-cancel status=%d body=%s", w.Code, w.Body.String())
	}
	cap, e := s.gateway.LocalAICapability(p)
	if e != nil {
		t.Fatal(e)
	}
	if cap.Budget.Remaining != 6 {
		t.Errorf("pre-cancel request admitted inference/start budget: %d", cap.Budget.Remaining)
	}
	if e = s.gateway.CancelLocalAIReview(p, plan.ID); e != nil {
		t.Errorf("pre-cancel consumed review: %v", e)
	}
	s.gateway.Close() // denies/cancels/joins any incorrectly admitted work
	if contacts.Load() != 0 {
		t.Fatal("pre-canceled HTTP request contacted the provider")
	}
}
