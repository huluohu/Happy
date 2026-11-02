package core

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func setAccessPolicy(t *testing.T, g *Gateway, p AccessLogPolicy) AccessLogReceipt {
	t.Helper()
	state, e := g.AccessLogPolicy(owner)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewAccessLog(owner, state.Version, p)
	if e != nil {
		t.Fatal(e)
	}
	r, e := g.ExecuteAccessLog(owner, plan.ID, "test-key-"+plan.ID)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestAccessLogGatewayApprovalPermissionsPagesAndRedaction(t *testing.T) {
	g := accessLogGatewayTest(t)
	os.Chmod(g.path[:strings.LastIndex(g.path, "/")], 0700)
	policy := AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}
	state, e := g.AccessLogPolicy(owner)
	if e != nil || state.Policy.Enabled {
		t.Fatal(state, e)
	}
	viewer := Principal{Actor: "reader", Session: "session", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
	if _, e = g.PreviewAccessLog(viewer, state.Version, policy); e == nil {
		t.Fatal("viewer changed policy")
	}
	plan, e := g.PreviewAccessLog(owner, state.Version, policy)
	if e != nil {
		t.Fatal(e)
	}
	other := owner
	other.Session = "other"
	if _, e = g.ExecuteAccessLog(other, plan.ID, "same-key"); e == nil {
		t.Fatal("approval transferable")
	}
	receipt, e := g.ExecuteAccessLog(owner, plan.ID, "same-key")
	if e != nil {
		t.Fatal(e)
	}
	again, e := g.ExecuteAccessLog(owner, plan.ID, "same-key")
	if e != nil || receipt != again {
		t.Fatal(again, e)
	}
	handler := g.accessLogs.wrap("alpha", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", "http://example.invalid/SECRET?api_key=SECRET", nil)
		r.Header.Set("Authorization", "Bearer SECRET")
		r.Header.Set("Cookie", "admin=SECRET")
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	g.accessLogs.capture("beta", "POST", 500, time.Millisecond)
	if e = g.accessLogs.flush(); e != nil {
		t.Fatal(e)
	}
	page, e := g.QueryAccessLog(viewer, AccessLogQuery{Limit: 2})
	if e != nil || len(page.Entries) != 2 || page.NextCursor == "" {
		t.Fatal(page, e)
	}
	g.accessLogs.capture("alpha", "GET", 200, time.Millisecond)
	g.accessLogs.flush()
	next, e := g.QueryAccessLog(viewer, AccessLogQuery{Limit: 2, Cursor: page.NextCursor})
	if e != nil || len(next.Entries) != 1 {
		t.Fatal(next, e)
	}
	if _, e = g.QueryAccessLog(viewer, AccessLogQuery{Service: "beta"}); e == nil {
		t.Fatal("foreign logs exposed")
	}
	if _, e = g.QueryAccessLog(owner, AccessLogQuery{Limit: 2, Cursor: page.NextCursor}); e == nil {
		t.Fatal("cursor transferred")
	}
	raw, _ := os.ReadFile(g.accessLogs.path)
	pub, _ := json.Marshal(page)
	if strings.Contains(string(raw)+string(pub), "SECRET") || strings.Contains(string(raw), "example.invalid") {
		t.Fatal("raw request leaked")
	}
}
func TestAccessLogPolicyCancelConflictExpiryUnknown(t *testing.T) {
	g := accessLogGatewayTest(t)
	policy := AccessLogPolicy{Enabled: true, RetentionHours: 1, MaxEntries: 16}
	plan, e := g.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelAccessLog(owner, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccessLog(owner, plan.ID, "cancelled"); e == nil {
		t.Fatal("cancelled approval executed")
	}
	plan, e = g.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	if _, e = g.ExecuteAccessLog(owner, plan.ID, "expired"); e == nil {
		t.Fatal("expired executed")
	}
	g.now = time.Now
	plan, e = g.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	appendAuditAction(t, g, "alpha")
	if _, e = g.ExecuteAccessLog(owner, plan.ID, "conflict"); e == nil {
		t.Fatal("stale config executed")
	}
	plan, e = g.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	writer := g.accessLogs.write
	g.accessLogs.write = func(b []byte) error {
		if e := writer(b); e != nil {
			return e
		}
		return errors.New("synthetic directory sync uncertainty")
	}
	r, e := g.ExecuteAccessLog(owner, plan.ID, "unknown")
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	if g.accessLogs.captureVersion.Load() != 0 {
		t.Fatal("unknown kept capture enabled")
	}
	if _, e = g.ExecuteAccessLog(owner, plan.ID, "another-key"); e == nil {
		t.Fatal("unknown retried")
	}
}
func TestAccessLogCursorFiltersPruningAndConcurrentApproval(t *testing.T) {
	g := accessLogGatewayTest(t)
	policy := AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16}
	setAccessPolicy(t, g, policy)
	for _, s := range []string{"alpha", "beta", "alpha"} {
		g.accessLogs.capture(s, "GET", 404, time.Millisecond)
	}
	g.accessLogs.flush()
	page, e := g.QueryAccessLog(owner, AccessLogQuery{Limit: 1, Service: "alpha", Method: "GET", StatusClass: 4})
	if e != nil || len(page.Entries) != 1 || page.NextCursor == "" {
		t.Fatal(page, e)
	}
	for _, q := range []AccessLogQuery{{Cursor: page.NextCursor, Limit: 2}, {Cursor: page.NextCursor, Limit: 1, Service: "beta"}, {Cursor: page.NextCursor + "x", Limit: 1}, {Limit: 101}, {Limit: -1}, {From: "bad"}, {From: time.Now().Format(time.RFC3339Nano), Until: time.Now().Add(-time.Hour).Format(time.RFC3339Nano)}, {Method: "SECRET"}, {StatusClass: 6}} {
		if _, e = g.QueryAccessLog(owner, q); e == nil {
			t.Fatal("invalid query accepted", q)
		}
	}
	state, _ := g.AccessLogPolicy(owner)
	a, e := g.PreviewAccessLog(owner, state.Version, policy)
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.PreviewAccessLog(owner, state.Version, policy)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 2)
	for _, plan := range []AccessLogPlan{a, b} {
		go func(plan AccessLogPlan) { _, e := g.ExecuteAccessLog(owner, plan.ID, "race-"+plan.ID); done <- e }(plan)
	}
	successes := 0
	for i := 0; i < 2; i++ {
		if <-done == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
	for i := 0; i < 20; i++ {
		g.accessLogs.capture("alpha", "GET", 200, time.Millisecond)
	}
	g.accessLogs.flush()
	if _, e = g.QueryAccessLog(owner, AccessLogQuery{Limit: 1, Service: "alpha", Method: "GET", StatusClass: 4, Cursor: page.NextCursor}); e == nil {
		t.Fatal("rotated snapshot accepted")
	}
}
func TestAccessLogRestartDiscardsApprovalAndReconcilesDurablePolicy(t *testing.T) {
	g := accessLogGatewayTest(t)
	policy := AccessLogPolicy{Enabled: true, RetentionHours: 1, MaxEntries: 16}
	plan, e := g.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	next, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if _, e = next.ExecuteAccessLog(owner, plan.ID, "old-plan"); e == nil {
		t.Fatal("old approval restored")
	}
	state, e := next.AccessLogPolicy(owner)
	if e != nil || state.Policy.Enabled {
		t.Fatal(state, e)
	}
	plan, e = next.PreviewAccessLog(owner, 0, policy)
	if e != nil {
		t.Fatal(e)
	}
	writer := next.accessLogs.write
	next.accessLogs.write = func(b []byte) error {
		if e := writer(b); e != nil {
			return e
		}
		return errors.New("synthetic postrename uncertainty")
	}
	r, e := next.ExecuteAccessLog(owner, plan.ID, "unknown-key")
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	recovered, e := next.AccessLogReceipt(owner, plan.ID, "unknown-key")
	if e != nil || recovered.Status != "unknown" {
		t.Fatal(recovered, e)
	}
	next.Close()
	third, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer third.Close()
	state, e = third.AccessLogPolicy(owner)
	if e != nil || !state.Policy.Enabled || state.Version != 1 || state.Status != "ready" {
		t.Fatal(state, e)
	}
	fresh := owner
	fresh.Session = "new-session-after-restart"
	verified, err := third.AccessLogReceipt(fresh, plan.ID, "unknown-key")
	if err != nil || verified.Status != "succeeded" || verified.ID != r.ID {
		t.Fatal("durable unknown receipt inaccessible", verified, err)
	}
	if _, e = third.ExecuteAccessLog(fresh, plan.ID, "different-key"); e == nil {
		t.Fatal("old approval became replayable")
	}
}

func accessLogGatewayTest(t *testing.T) *Gateway {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("access log custody unavailable until native Windows ACL support is qualified")
	}
	return openTest(t)
}
