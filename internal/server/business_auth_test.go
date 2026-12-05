package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBusinessAuthHTTPStrictStageAndSessionOwnership(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	body := `{"service":"business","username":"visitor","password":"independent business synthetic phrase"}`
	for _, bad := range []string{strings.Replace(body, `"username":"visitor"`, `"username":"visitor","username":"other"`, 1), strings.Replace(body, `"password":`, `"Password":`, 1), strings.Replace(body, `"password":"independent business synthetic phrase"`, `"password":null`, 1), strings.Replace(body, "independent business synthetic phrase", strings.Repeat("a", 9000), 1)} {
		w := request(s, "POST", "/api/http/auth/stage", bad, cookie)
		if w.Code != 400 || strings.Contains(w.Body.String(), "synthetic phrase") {
			t.Fatal("unsafe stage body", w.Code)
		}
	}
	w := request(s, "POST", "/api/http/auth/stage", body, cookie)
	if w.Code != 200 {
		t.Fatal("stage", w.Code, w.Body.String())
	}
	var stage core.BusinessAuthStage
	if e := json.Unmarshal(w.Body.Bytes(), &stage); e != nil || stage.ID == "" {
		t.Fatal(e)
	}
	if strings.Contains(w.Body.String(), "visitor") || strings.Contains(w.Body.String(), "synthetic phrase") {
		t.Fatal("credential in response")
	}
	request(s, "POST", "/api/logout", `{}`, cookie)
	if w = request(s, "POST", "/api/http/auth/discard", `{"stageId":"`+stage.ID+`"}`, cookie); w.Code != 401 {
		t.Fatal("retired transport session kept stage rights", w.Code)
	}
}

// The body must stay bounded, deadline-protected and outside the session lock.
// A changed transport stamp during reading must be checked before core ingress.
type businessAuthReadBody struct {
	reader io.Reader
	before func()
	read   int
}

func (b *businessAuthReadBody) Read(p []byte) (int, error) {
	if b.before != nil {
		action := b.before
		b.before = nil
		action()
	}
	n, e := b.reader.Read(p)
	b.read += n
	return n, e
}
func (*businessAuthReadBody) Close() error { return nil }

type businessAuthDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *businessAuthDeadlineWriter) SetReadDeadline(at time.Time) error {
	w.deadlines = append(w.deadlines, at)
	return nil
}

type businessAuthReadFailure struct{}

func (businessAuthReadFailure) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestBusinessAuthHTTPStageReadBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reader io.Reader
		status int
		stale  bool
	}{
		{"read-error", businessAuthReadFailure{}, 400, false},
		{"bounded-read", strings.NewReader(strings.Repeat(" ", 70000)), 400, false},
		{"stamp-changed-after-body", strings.NewReader(httpUsersBody(1)), 401, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/http/auth/stage", nil)
			r.Header.Set("Content-Type", "application/json")
			body := &businessAuthReadBody{reader: tc.reader}
			if tc.stale {
				body.before = func() { r.Header.Set("X-Happy-Session", "stale-transport-stamp") }
			}
			r.Body = body
			w := &businessAuthDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			start := time.Now()
			(&Server{}).businessAuth(w, r, core.Principal{})
			if w.Code != tc.status {
				t.Fatal("read/stamp gate failed", w.Code)
			}
			if body.read > 65537 {
				t.Fatal("body read beyond limit+1", body.read)
			}
			if len(w.deadlines) != 2 || w.deadlines[0].Before(start.Add(4*time.Second)) || w.deadlines[0].After(start.Add(6*time.Second)) || !w.deadlines[1].IsZero() {
				t.Fatal("read deadline/reset lost")
			}
		})
	}
}

func TestBusinessAuthHTTPLogoutDuringBody(t *testing.T) {
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	reader, writer := io.Pipe()
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/http/auth/stage", reader)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.AddCookie(c)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	if _, e := writer.Write([]byte(`{"service":"business",`)); e != nil {
		t.Fatal(e)
	}
	if out := request(s, "POST", "/api/logout", `{}`, c); out.Code != 200 {
		t.Fatal(out.Code)
	}
	_, _ = writer.Write([]byte(`"users":[{"username":"private-guest","password":"independent business synthetic phrase"}]}`))
	_ = writer.Close()
	<-done
	if w.Code == 200 {
		t.Fatal("logout during body published stage")
	}
	if strings.Contains(w.Body.String(), httpUsersPassword) {
		t.Fatal("stale error reflected secret")
	}
	if w = request(s, "POST", "/api/http/auth/stage", httpUsersBody(1), c); w.Code != http.StatusUnauthorized {
		t.Fatal("retired session accepted")
	}
}
