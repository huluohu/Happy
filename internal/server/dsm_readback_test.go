package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

// Use real local password sessions and the existing file route. Only the NAS
// installation and two native observations are replaced for this transport test.
func TestDSMReadbackOwnerSession(t *testing.T) {
	s := enrolledFixture(t)
	s.requireTLS = true
	s.origin = "https://127.0.0.1:16666"
	login := func() core.Principal {
		p, err := s.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", core.NewID())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.gateway.IssueManagementSession(p); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		s.sessions[p.Session] = session{p, time.Now().Add(time.Minute)}
		s.mu.Unlock()
		return p
	}
	owner, other := login(), login()
	call := func(p core.Principal, action, id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", s.origin+dsmReadbackPath+action, strings.NewReader(body))
		req.URL.Host, req.URL.Scheme = "", ""
		req.Header.Set("Origin", s.origin)
		req.Header.Set("X-Happy-Session", s.sessionStamp(p))
		req.AddCookie(&http.Cookie{Name: core.ManagementCookieName, Value: p.Session})
		if id != "" {
			req.Header.Set(dsmReviewHeader, id)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	if call(owner, "preview", "", "").Code == 200 {
		t.Fatal("opt-in required")
	}
	var checks atomic.Int32
	denied := make(chan struct{}, 2)
	s.dsm = &dsmReadback{eligible: func(p core.Principal) bool { return p.Actor == owner.Actor }, review: func(ctx context.Context, p core.Principal, prompt func(core.DSMRelocationReview) string) error {
		checks.Add(1)
		id := core.NewID()
		if prompt(core.DSMRelocationReview{ID: id, Expires: time.Now().Add(time.Minute), Files: 2, Bytes: 300}) != id {
			denied <- struct{}{}
			return errors.New("cancelled")
		}
		checks.Add(1)
		return nil
	}}
	for _, action := range []string{"preview?path=/tmp", "activate", "confirm", "cancel"} {
		if call(owner, action, "", "").Code == 200 {
			t.Fatal(action)
		}
	}
	if call(owner, "preview", "", "{}").Code == 200 || call(owner, "preview", core.NewID(), "").Code == 200 || checks.Load() != 0 {
		t.Fatal("unexpected input")
	}
	preview := func() string {
		w := call(owner, "preview", "", "")
		var view struct {
			ID    string
			Files int
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || len(view.ID) != 48 || view.Files != 2 || strings.Contains(w.Body.String(), owner.Session) {
			t.Fatal(w.Code, w.Body.String())
		}
		return view.ID
	}
	id := preview()
	if call(other, "confirm", id, "").Code == 200 || call(owner, "preview", "", "").Code == 200 || call(owner, "confirm", core.NewID(), "").Code == 200 || checks.Load() != 1 {
		t.Fatal("wrong or overlapping session")
	}
	w := call(owner, "confirm", id, "")
	if w.Code != 200 || w.Body.String() != `{"authorized":false,"checked":true}` || checks.Load() != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
	if call(owner, "confirm", id, "").Code == 200 {
		t.Fatal("replay")
	}
	id = preview()
	if call(owner, "cancel", id, "").Code != 200 || call(owner, "confirm", id, "").Code == 200 {
		t.Fatal("cancel")
	}
	select {
	case <-denied:
	case <-time.After(time.Second):
		t.Fatal("worker failed to close")
	}
	id = preview()
	s.mu.Lock()
	s.removeSessionLocked(owner.Session)
	s.mu.Unlock()
	select {
	case <-denied:
	case <-time.After(time.Second):
		t.Fatal("logout failed to cancel review")
	}
	if call(owner, "confirm", id, "").Code != 401 || checks.Load() != 4 {
		t.Fatal("stale authority")
	}
}
