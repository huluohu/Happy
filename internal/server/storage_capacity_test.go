package server

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Own the real fixture directory so expected platform/filesystem status is
// determined independently of the response under test.
func capacitySetup(t *testing.T) (*Server, string) {
	t.Helper()
	directory := t.TempDir()
	g, err := core.Open(filepath.Join(directory, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return New(g, "secret-local-token", "127.0.0.1:16666", nil), directory
}

func assertCapacityFixtureReport(t *testing.T, report core.StorageCapacityReport, directory string) {
	t.Helper()
	wantStatus, wantReason := capacityFixtureExpectation(t, directory)
	if report.Schema != 1 || report.Target != "management_data" ||
		report.Status != wantStatus || report.Reason != wantReason ||
		(report.Capacity != nil) != (wantStatus == "observed") ||
		report.SecurityAssessment != "not_performed" || report.SampledAt.IsZero() ||
		report.SampledAt.Location() != time.UTC {
		t.Fatalf("report=%+v want status=%s reason=%s", report, wantStatus, wantReason)
	}
}

func TestStorageCapacityHTTPBoundary(t *testing.T) {
	s, directory := capacitySetup(t)
	cookie := login(t, s)
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
	}{
		{"method", "POST", "/api/storage/capacity", "", 405},
		{"query", "GET", "/api/storage/capacity?path=/private", "", 400},
		{"duplicate-query", "GET", "/api/storage/capacity?a=1&a=2", "", 400},
		{"body", "GET", "/api/storage/capacity", "x", 400},
		{"whitespace-body", "GET", "/api/storage/capacity", " ", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(s, tc.method, tc.path, tc.body, cookie)
			if w.Code != tc.status {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
	if w := request(s, "GET", "/api/storage/capacity", "", nil); w.Code != 401 {
		t.Fatal(w.Code, w.Body.String())
	}
	r := httptest.NewRequest("GET", "http://attacker.invalid/api/storage/capacity", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	// A stale tracked-session header must be rejected before admission.
	stale := httptest.NewRequest("GET", "http://127.0.0.1:16666/api/storage/capacity", nil)
	stale.AddCookie(cookie)
	stale.Header.Set("X-Happy-Session", "stale-session")
	staleOut := httptest.NewRecorder()
	s.ServeHTTP(staleOut, stale)
	if staleOut.Code != 401 {
		t.Fatal(staleOut.Code, staleOut.Body.String())
	}
	// Body inspection is bounded even for unknown-length/chunked streams.
	body := &capacityBody{remaining: 1000000}
	r = httptest.NewRequest("GET", "http://127.0.0.1:16666/api/storage/capacity", body)
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 400 || body.read != 1 {
		t.Fatal(w.Code, body.read, w.Body.String())
	}
	// Invalid boundary calls above must not consume the observation budget.
	w = request(s, "GET", "/api/storage/capacity", "", cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var out core.StorageCapacityReport
	if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil {
		t.Fatal(e)
	}
	assertCapacityFixtureReport(t, out, directory)
	if w.Body.Len() >= 2048 || strings.Contains(w.Body.String(), "/tmp") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Header(), w.Body.String())
	}
	if w = request(s, "GET", "/api/storage/capacity", "", cookie); w.Code != 429 || !strings.Contains(w.Body.String(), "storage_capacity_busy") {
		t.Fatal(w.Code, w.Body.String())
	}
	// A valid viewer/scoped session is forbidden before admission, not busy.
	for _, p := range []core.Principal{{Actor: "viewer", Session: "v", Role: "viewer"}, {Actor: "scoped-owner", Session: "s", Role: "owner", Scoped: true}} {
		c := &http.Cookie{Name: cookie.Name, Value: core.NewID()}
		s.mu.Lock()
		s.sessions[c.Value] = session{principal: p, expires: time.Now().Add(time.Hour)}
		s.mu.Unlock()
		if w = request(s, "GET", "/api/storage/capacity", "", c); w.Code != 403 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	s.mu.Lock()
	entry := s.sessions[cookie.Value]
	entry.expires = time.Now().Add(-time.Second)
	s.sessions[cookie.Value] = entry
	s.mu.Unlock()
	if w = request(s, "GET", "/api/storage/capacity", "", cookie); w.Code != 401 {
		t.Fatal(w.Code, w.Body.String())
	}
}

type capacityBody struct{ remaining, read int }

func (b *capacityBody) Read(out []byte) (int, error) {
	if b.remaining == 0 {
		return 0, io.EOF
	}
	n := len(out)
	if n > b.remaining {
		n = b.remaining
	}
	for i := 0; i < n; i++ {
		out[i] = 'x'
	}
	b.remaining -= n
	b.read += n
	return n, nil
}

// Maintains the independent review's concrete bootstrap-token reproduction.
// EOF is a valid empty body; revocation happens after outer authentication.
type capacityDelayedEmptyBody struct{ entered, release chan struct{} }

func (b *capacityDelayedEmptyBody) Read([]byte) (int, error) {
	close(b.entered)
	<-b.release
	return 0, io.EOF
}
func capacityWait(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(3 * time.Second):
		t.Fatal("capacity HTTP synchronization timeout")
	}
}
func TestStorageCapacityRevokedTransportSession(t *testing.T) {
	for _, mode := range []string{"logout", "expire"} {
		t.Run(mode, func(t *testing.T) {
			s := setup(t)
			cookie := login(t, s)
			body := &capacityDelayedEmptyBody{make(chan struct{}), make(chan struct{})}
			r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16666/api/storage/capacity", body)
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { s.ServeHTTP(w, r); close(done) }()
			capacityWait(t, body.entered)
			if mode == "logout" {
				if out := request(s, "POST", "/api/logout", `{}`, cookie); out.Code != 200 {
					close(body.release)
					t.Fatal(out.Code, out.Body.String())
				}
			} else {
				s.mu.Lock()
				old := s.sessions[cookie.Value]
				old.expires = time.Now().Add(-time.Second)
				s.sessions[cookie.Value] = old
				s.mu.Unlock()
			}
			close(body.release)
			capacityWait(t, done)
			if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "capacity") {
				t.Fatalf("%s session published capacity: status=%d body=%s", mode, w.Code, w.Body.String())
			}
			// Rejection must occur before a probe consumes the one-second budget.
			fresh := login(t, s)
			out := request(s, "GET", "/api/storage/capacity", "", fresh)
			if out.Code != 200 {
				t.Fatal("revoked body request consumed capacity budget", out.Code, out.Body.String())
			}
		})
	}
}

// The private read-function seam mirrors the existing full-audit handler seam.
// It blocks AFTER the real Gateway probe has returned, not inside a native
// syscall. This deterministically exercises the handler's publication boundary.
func TestStorageCapacityTransportSessionAfterRead(t *testing.T) {
	for _, mode := range []string{"live", "logout", "expire", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			s, directory := capacitySetup(t)
			cookie := login(t, s)
			r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16666/api/storage/capacity", nil)
			r.AddCookie(cookie)
			p, ok := s.authenticate(r)
			if !ok {
				t.Fatal("positive bootstrap authentication control")
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var report core.StorageCapacityReport
			var readErr error
			read := func(ctx context.Context, p core.Principal) (core.StorageCapacityReport, error) {
				report, readErr = s.gateway.ReadStorageCapacity(ctx, p)
				close(entered)
				<-release
				return report, readErr
			}
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { s.serveStorageCapacity(w, r, p, read); close(done) }()
			capacityWait(t, entered)
			if readErr != nil {
				close(release)
				t.Fatal("real probe did not complete", report, readErr)
			}
			switch mode {
			case "logout":
				if out := request(s, "POST", "/api/logout", `{}`, cookie); out.Code != 200 {
					close(release)
					t.Fatal(out.Code, out.Body.String())
				}
			case "expire":
				s.mu.Lock()
				old := s.sessions[cookie.Value]
				old.expires = time.Now().Add(-time.Second)
				s.sessions[cookie.Value] = old
				s.mu.Unlock()
			case "replacement":
				// A different valid authenticated session at this lookup must not satisfy
				// a liveness-only reauthentication that ignores the originating principal.
				fresh := login(t, s)
				s.mu.Lock()
				s.sessions[cookie.Value] = s.sessions[fresh.Value]
				s.mu.Unlock()
			}
			close(release)
			capacityWait(t, done)
			assertCapacityFixtureReport(t, report, directory)
			if mode == "live" {
				if w.Code != 200 {
					t.Fatal(w.Code, w.Body.String())
				}
				var published core.StorageCapacityReport
				if err := json.Unmarshal(w.Body.Bytes(), &published); err != nil {
					t.Fatal(err)
				}
				assertCapacityFixtureReport(t, published, directory)
			} else if w.Code != 401 || strings.Contains(w.Body.String(), "capacity") {
				t.Fatalf("%s transport session published completed sample: status=%d body=%s", mode, w.Code, w.Body.String())
			}
		})
	}
}

// The UI capability must not borrow mutation permissions or require enrollment.
// These requests use real bootstrap/account login and unchanged state auth.
func TestStorageCapacityStateCapability(t *testing.T) {
	for _, tc := range []struct {
		name, username                     string
		enrolled, want, wantWrite, blocked bool
	}{
		{"owner", "fixture-owner", true, true, true, false},
		{"viewer", "capacity-viewer", true, false, false, false},
		{"scoped-owner", "capacity-scoped", true, false, true, false},
		{"bootstrap-owner", "", false, true, true, false},
		{"write-blocked-bootstrap-owner", "", false, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *Server
			var cookie *http.Cookie
			if tc.enrolled {
				s = enrolledFixture(t, identity.Account{Username: "capacity-viewer", DisplayName: "Capacity viewer", Role: "viewer"}, identity.Account{Username: "capacity-scoped", DisplayName: "Capacity scoped owner", Role: "owner", Scoped: true, ServiceNames: []string{"synthetic-service"}})
				cookie = namedProfileLogin(t, s, tc.username)
			} else {
				path := filepath.Join(t.TempDir(), "state.json")
				g, e := core.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(g.Close)
				s = New(g, "secret-local-token", "127.0.0.1:16666", nil)
				cookie = login(t, s)
				if tc.blocked {
					r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16666/api/state", nil)
					r.AddCookie(cookie)
					p, ok := s.authenticate(r)
					if !ok {
						t.Fatal("bootstrap fixture authentication")
					}
					plan, e := g.Preview(p, core.Spec{Name: "capacity-write-failure", Listen: "127.0.0.1:18888", Target: "127.0.0.1:19999", Enabled: false})
					if e != nil {
						t.Fatal(e)
					}
					// Induce a real failed state save on test-owned storage, not a changed
					// permission or a test-only production setter. The original file is kept.
					if e = os.Rename(path, path+".before-failure"); e != nil {
						t.Fatal(e)
					}
					if e = os.Mkdir(path, 0700); e != nil {
						t.Fatal(e)
					}
					if _, e = g.Execute(p, plan.ID, "capacity-write-failure"); e == nil || e.Error() != "outcome_unknown" {
						t.Fatal("fixture did not fence writes", e)
					}
				}
			}
			for i := 0; i < 3; i++ {
				out := request(s, "GET", "/api/state", "", cookie)
				if out.Code != 200 {
					t.Fatal(out.Code, out.Body.String())
				}
				var state map[string]any
				if e := json.Unmarshal(out.Body.Bytes(), &state); e != nil {
					t.Fatal(e)
				}
				value, exists := state["canReadStorageCapacity"]
				capability, isBool := value.(bool)
				if !exists || !isBool || capability != tc.want {
					t.Fatalf("canReadStorageCapacity=%v exists=%v want=%v body=%s", value, exists, tc.want, out.Body.String())
				}
				if state["canWrite"] != tc.wantWrite || state["writeBlocked"] != tc.blocked {
					t.Fatal("mutation capability or write fence changed", out.Body.String())
				}
				version, ok := state["identityVersion"].(float64)
				if !ok || (version > 0) != tc.enrolled {
					t.Fatal("wrong authentication fixture", out.Body.String())
				}
				if !tc.enrolled && state["canManageAccounts"] != false {
					t.Fatal("bootstrap fixture unexpectedly has account-management capability")
				}
				if _, ok := state["capacity"]; ok {
					t.Fatal("state must not embed a capacity sample")
				}
				if _, ok := state["storageCapacity"]; ok {
					t.Fatal("state must not embed a capacity sample")
				}
			}
			// State reads advertise permission only. They must not admit a capacity
			// probe, consume its one-second budget, or expose metrics for denied roles.
			out := request(s, "GET", "/api/storage/capacity", "", cookie)
			wantStatus := 403
			if tc.want {
				wantStatus = 200
			}
			if out.Code != wantStatus {
				t.Fatal("state permission differs from read endpoint or state consumed probe budget", out.Code, out.Body.String())
			}
		})
	}
}
