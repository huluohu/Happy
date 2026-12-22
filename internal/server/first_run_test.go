package server

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func startFirstRun(t *testing.T, claim func(FirstRunClaim) error, assets fs.FS) (*FirstRun, *httptest.Server, string) {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	origin := "https://" + ts.Listener.Addr().String()
	f, e := NewFirstRun(FirstRunOptions{Origin: origin, Assets: assets, Claim: claim})
	if e != nil {
		ts.Close()
		t.Fatal(e)
	}
	ts.Config.Handler = f
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return f, ts, origin
}

func firstRunDo(t *testing.T, ts *httptest.Server, method, path, host, origin, contentType, body string) (int, string, http.Header) {
	t.Helper()
	r, e := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if host != "" {
		r.Host = host
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	response, e := ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(response.Body)
	if e != nil {
		t.Fatal(e)
	}
	return response.StatusCode, string(raw), response.Header
}

const firstRunJSON = `{"ticket":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","username":"alice","displayName":"Alice","password":"violet lantern river stone","confirm":"violet lantern river stone"}`

func TestFirstRunServesOnlySetupModeThePageAndReadiness(t *testing.T) {
	_, ts, origin := startFirstRun(t, func(FirstRunClaim) error { return errors.New("unexpected claim") }, fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>setup</title>")}})
	status, body, header := firstRunDo(t, ts, "GET", "/health/ready", "", "", "", "")
	if status != 200 || body != `{"status":"setup"}`+"\n" {
		t.Fatalf("readiness %d %q", status, body)
	}
	if header.Get("Cache-Control") != "no-store" || !strings.Contains(header.Get("Content-Security-Policy"), "frame-ancestors 'none'") || header.Get("X-Content-Type-Options") != "nosniff" || header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("headers %v", header)
	}
	if status, body, _ = firstRunDo(t, ts, "GET", "/api/auth/mode", "", "", "", ""); status != 200 || body != `{"kind":"first-run"}`+"\n" {
		t.Fatalf("mode %d %q", status, body)
	}
	if status, body, _ = firstRunDo(t, ts, "GET", "/", "", "", "", ""); status != 200 || !strings.Contains(body, "<title>setup</title>") {
		t.Fatalf("page %d %q", status, body)
	}
	for _, path := range []string{"/api/state", "/api/login", "/api/account/me", "/api/files", "/api/auth/mode/"} {
		if status, body, _ = firstRunDo(t, ts, "GET", path, "", "", "", ""); status != 404 || !strings.Contains(body, "not_found") {
			t.Fatalf("%s %d %q", path, status, body)
		}
	}
	if status, body, _ = firstRunDo(t, ts, "POST", "/api/state", "", origin, "application/json", "{}"); status != 404 || !strings.Contains(body, "not_found") {
		t.Fatalf("authenticated route %d %q", status, body)
	}
	for _, path := range []string{"/mcp", "/setup", "/api/auth/mode"} {
		if status, _, _ = firstRunDo(t, ts, "POST", path, "", origin, "application/json", "{}"); status != 404 && path != "/api/auth/mode" || path == "/api/auth/mode" && status != 405 {
			t.Fatalf("POST %s %d", path, status)
		}
	}
	if status, body, _ = firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", "{}"); status != 400 || !strings.Contains(body, "invalid_input") {
		t.Fatalf("empty claim %d %q", status, body)
	}
	if status, _, _ = firstRunDo(t, ts, "POST", "/health/ready", "", origin, "application/json", ""); status != 405 {
		t.Fatalf("readiness method %d", status)
	}
	_, ts, _ = startFirstRun(t, func(FirstRunClaim) error { return errors.New("unexpected claim") }, nil)
	if status, _, _ = firstRunDo(t, ts, "GET", "/", "", "", "", ""); status != 404 {
		t.Fatalf("page without assets %d", status)
	}
}

func TestFirstRunRefusesRequestsWithoutTLSHostAndOrigin(t *testing.T) {
	_, ts, origin := startFirstRun(t, func(FirstRunClaim) error { t.Fatal("a refused request reached the claim"); return nil }, nil)
	recorder := httptest.NewRecorder()
	// An http.Request built by hand has no TLS state, unlike httptest.NewRequest for https targets.
	plain, e := http.NewRequest("POST", "http://"+origin[len("https://"):]+"/api/setup/claim", strings.NewReader(firstRunJSON))
	if e != nil {
		t.Fatal(e)
	}
	plain.Header.Set("Origin", origin)
	plain.Header.Set("Content-Type", "application/json")
	ts.Config.Handler.ServeHTTP(recorder, plain)
	if recorder.Code != 403 || !strings.Contains(recorder.Body.String(), "tls_required") {
		t.Fatalf("plain HTTP %d %q", recorder.Code, recorder.Body.String())
	}
	for _, r := range []struct {
		method, path, host, origin, contentType, body, want string
		status                                              int
	}{
		{"GET", "/api/auth/mode", "evil.example:443", "", "", "", "host_denied", 403},
		{"GET", "/health/ready", "evil.example:443", "", "", "", "host_denied", 403},
		{"POST", "/api/setup/claim", "", "", "application/json", firstRunJSON, "origin_denied", 403},
		{"POST", "/api/setup/claim", "", "https://evil.example", "application/json", firstRunJSON, "origin_denied", 403},
		{"POST", "/api/setup/claim", "", "null", "application/json", firstRunJSON, "origin_denied", 403},
		{"GET", "/api/auth/mode", "", "https://evil.example", "", "", "origin_denied", 403},
		{"GET", "/health/ready", "", origin, "", "", "setup", 200},
		{"POST", "/", "", origin, "application/json", "", "", 404},
		{"GET", "/health/ready", "", "", "", "", "setup", 200},
	} {
		status, body, _ := firstRunDo(t, ts, r.method, r.path, r.host, r.origin, r.contentType, r.body)
		if status != r.status || !strings.Contains(body, r.want) {
			t.Fatalf("%s %s host=%q origin=%q %d %q", r.method, r.path, r.host, r.origin, status, body)
		}
	}
}

func TestFirstRunValidatesTheClaimBeforeTouchingTheAccount(t *testing.T) {
	calls := 0
	_, ts, origin := startFirstRun(t, func(FirstRunClaim) error { calls++; return nil }, nil)
	for _, r := range []struct {
		contentType, body string
		status            int
		code              string
	}{
		{"text/plain", firstRunJSON, 415, "content_type"},
		{"", firstRunJSON, 415, "content_type"},
		{"application/json", strings.Replace(firstRunJSON, `"ticket":`, `"Ticket":`, 1), 400, "invalid_input"},
		{"application/json", strings.TrimSuffix(firstRunJSON, "}") + `,"extra":"x"}`, 400, "invalid_input"},
		{"application/json", strings.Replace(firstRunJSON, `"confirm":"violet lantern river stone"`, `"confirm":"violet lantern river stone","password":"x"`, 1), 400, "invalid_input"},
		{"application/json", strings.Replace(firstRunJSON, `"username":"alice"`, `"username":7`, 1), 400, "invalid_input"},
		{"application/json", strings.Replace(firstRunJSON, `"displayName":"Alice",`, "", 1), 400, "invalid_input"},
		{"application/json", strings.Replace(firstRunJSON, `"displayName":"Alice"`, `"displayName":"`+strings.Repeat("a", 400)+`"`, 1), 400, "invalid_input"},
		{"application/json", `{"ticket":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","username":"alice","displayName":"Alice","password":"violet lantern river stone","confirm":"violet lantern river stone"}{}`, 400, "invalid_input"},
		{"application/json", strings.Replace(firstRunJSON, `"ticket":"`, `"ticket":"\xff`, 1), 400, "invalid_input"},
		{"application/json", `{"ticket":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","username":"alice","displayName":"Alice","password":"` + strings.Repeat("p", 5000) + `"}`, 400, "invalid_input"},
		{"application/json", "[]", 400, "invalid_input"},
	} {
		status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, r.contentType, r.body)
		if status != r.status || !strings.Contains(body, r.code) {
			t.Fatalf("%.60q %d %q", r.body, status, body)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid input reached the claim %d times", calls)
	}
}

func TestFirstRunSuccessfulClaimReportsOnceAndCloses(t *testing.T) {
	var got []FirstRunClaim
	f, ts, origin := startFirstRun(t, func(c FirstRunClaim) error { got = append(got, c); return nil }, nil)
	status, body, header := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON)
	if status != 200 || body != `{"status":"enrolled"}`+"\n" || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("claim %d %q %v", status, body, header)
	}
	if len(got) != 1 || got[0] != (FirstRunClaim{Ticket: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Username: "alice", DisplayName: "Alice", Password: "violet lantern river stone", Confirm: "violet lantern river stone"}) {
		t.Fatalf("claim forwarded as %+v", got)
	}
	select {
	case <-f.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done stayed open after enrollment")
	}
	if status, body, _ = firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON); status != 409 || !strings.Contains(body, "first_run_complete") {
		t.Fatalf("second claim %d %q", status, body)
	}
	if status, body, _ = firstRunDo(t, ts, "GET", "/api/auth/mode", "", "", "", ""); status != 200 || body != `{"kind":"first-run"}`+"\n" {
		t.Fatalf("mode %d %q", status, body)
	}
	if status, body, _ = firstRunDo(t, ts, "GET", "/health/ready", "", "", "", ""); status != 200 || body != `{"status":"setup"}`+"\n" {
		t.Fatalf("readiness %d %q", status, body)
	}
	if len(got) != 1 {
		t.Fatalf("claim ran %d times", len(got))
	}
}

func TestFirstRunRefusedClaimKeepsSetupOpenWithoutEchoingSecrets(t *testing.T) {
	for _, refusal := range []string{"first_run_ticket_invalid", "password_blocked", "password_invalid", "identity_invalid", "folders_enrollment_unavailable"} {
		f, ts, origin := startFirstRun(t, func(FirstRunClaim) error { return errors.New(refusal) }, nil)
		status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON)
		if status != 409 || body != `{"code":"`+refusal+`"}`+"\n" {
			t.Fatalf("%s %d %q", refusal, status, body)
		}
		select {
		case <-f.Done():
			t.Fatalf("%s closed setup", refusal)
		default:
		}
	}
	// Hashing capacity is reported the way sign-in reports it.
	_, ts, origin := startFirstRun(t, func(FirstRunClaim) error { return errors.New("password_busy") }, nil)
	if status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON); status != 429 || !strings.Contains(body, "rate_limited") {
		t.Fatalf("password_busy %d %q", status, body)
	}
	_, ts, origin = startFirstRun(t, func(FirstRunClaim) error { return errors.New("open /var/lib/happy/state.json: permission denied") }, nil)
	status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON)
	if status != 409 || body != `{"code":"first_run_unavailable"}`+"\n" {
		t.Fatalf("unexpected failure %d %q", status, body)
	}
}

func TestFirstRunLimitsClaimAttemptsPerSource(t *testing.T) {
	calls := 0
	_, ts, origin := startFirstRun(t, func(FirstRunClaim) error { calls++; return errors.New("first_run_ticket_invalid") }, nil)
	for attempt := 0; attempt < 8; attempt++ {
		if status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON); status != 409 {
			t.Fatalf("attempt %d %d %q", attempt, status, body)
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		if status, body, _ := firstRunDo(t, ts, "POST", "/api/setup/claim", "", origin, "application/json", firstRunJSON); status != 429 || !strings.Contains(body, "rate_limited") {
			t.Fatalf("attempt %d %d %q", attempt, status, body)
		}
	}
	if calls != 8 {
		t.Fatalf("claim ran %d times", calls)
	}
}

func TestFirstRunNeedsAnOperatorOriginAndAClaim(t *testing.T) {
	claim := func(FirstRunClaim) error { return nil }
	for _, origin := range []string{"", "http://localhost:16666", "https://localhost", "https://Localhost:16666", "https://localhost:16666/", "https://localhost:80"} {
		if _, e := NewFirstRun(FirstRunOptions{Origin: origin, Claim: claim}); e == nil {
			t.Fatalf("accepted origin %q", origin)
		}
	}
	if _, e := NewFirstRun(FirstRunOptions{Origin: "https://localhost:16666"}); e == nil {
		t.Fatal("accepted a missing claim")
	}
	if _, e := NewFirstRun(FirstRunOptions{Origin: "https://localhost:16666", Claim: claim}); e != nil {
		t.Fatal(e)
	}
}
