package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/identity"
)

func TestBaiduPairLocalControlWithoutWriteCustody(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer"})
	login := func(name string) *http.Cookie {
		intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
		w := request(s, "POST", "/api/login", `{"username":"`+name+`","password":"synthetic enrolled server fixture"}`, intent)
		if w.Code != 200 {
			t.Fatal("login failed", w.Code)
		}
		return w.Result().Cookies()[0]
	}
	owner, viewer := login("fixture-owner"), login("fixture-viewer")
	p := s.sessions[owner.Value].principal
	s.requireTLS, s.origin = true, "https://127.0.0.1:16666"
	f := &baiduReceiptGrantFixture{scope: cloudstorage.BrowserStatus{Available: true, Directory: true, Connected: true}}
	s.regionalStorage = map[string]regionalStorageProvider{"baidu": f}
	route := "pair-schedule"
	call := func(user *http.Cookie, action, body string) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		r := httptest.NewRequest(method, s.origin+regionalPrefix+"baidu/"+route+"/"+action, strings.NewReader(body)).WithContext(ctx)
		r.AddCookie(user)
		r.Header.Set("X-Happy-Session", s.sessionStamp(s.sessions[user.Value].principal))
		r.Header.Set("Origin", s.origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j := &storageScheduleJob{provider: baiduPairSchedule, owner: p, cancel: cancel, done: make(chan struct{}),
		baiduPairReceiptRevision: strings.Repeat("a", 48), baiduPairPresetID: "private-preset",
		status: storageScheduleStatus{Active: true, State: "waiting", Source: "private-source", Target: "private-target",
			Rounds: 1, TotalUploaded: 2, TotalImported: 3, CheckUploadName: "private-file"}}
	s.storageSchedule = j
	if call(owner, "start", "{}").Code != 404 || call(owner, "stop", "{}").Code != 404 {
		t.Fatal("the normal write-dependent routes must stay fenced")
	}
	if call(viewer, "local-status", "").Code != 403 || call(owner, "local-status", "{}").Code != 405 ||
		call(owner, "local-stop", "").Code != 405 || call(owner, "local-stop", "{}").Code != 400 {
		t.Fatal("unexpected authority, method or body admission")
	}
	read := func() baiduPairLocalView {
		w := call(owner, "local-status", "")
		var v baiduPairLocalView
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &v) != nil ||
			strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), j.baiduPairReceiptRevision) {
			t.Fatal("invalid local response", w.Code, w.Body.String())
		}
		return v
	}
	v := read()
	if !v.Running || len(v.Job) != 64 || v.Rounds != 1 || v.TotalUploaded != 2 || v.TotalImported != 3 {
		t.Fatal("missing in-memory job progress", v)
	}
	stop := `{"job":"` + v.Job + `"}`
	if call(viewer, "local-stop", stop).Code != 403 || call(owner, "local-stop", `{"confirm":true,"job":"`+v.Job+`"}`).Code != 400 {
		t.Fatal("stop admitted another role or a start payload")
	}
	for _, change := range []string{"session", "epoch", "other job", "other provider"} {
		copy := *j
		switch change {
		case "session":
			copy.owner.Session += "-other"
		case "epoch":
			copy.owner.IdentityEpoch += "-other"
		case "other job":
			copy.baiduPairReceiptRevision = strings.Repeat("b", 48)
		case "other provider":
			copy.provider = baiduUploadSchedule
		}
		s.storageSchedule = &copy
		if change != "other job" && read() != (baiduPairLocalView{}) {
			t.Fatal(change, "foreign job disclosed")
		}
		if call(owner, "local-stop", stop).Code != 409 || ctx.Err() != nil {
			t.Fatal(change, "stale stop accepted")
		}
	}
	s.storageSchedule = j
	stopped := make(chan *httptest.ResponseRecorder, 1)
	go func() { stopped <- call(owner, "local-stop", stop) }()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("cancel was not requested")
	}
	select {
	case <-stopped:
		t.Fatal("stop acknowledged before worker drained")
	default:
	}
	s.storageScheduleMu.Lock()
	j.status.Active, j.status.State = false, "check-remote"
	j.status.TotalUploaded++
	close(j.done)
	s.storageScheduleMu.Unlock()
	w := <-stopped
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"stopped":true`) || call(owner, "local-stop", stop).Code != 409 {
		t.Fatal("undrained or repeated stop", w.Code)
	}
	if got := read(); got.Running || got.Job != "" || got.TotalUploaded != 3 || got.State != "check-remote" ||
		j.baiduPairPresetID != "private-preset" || j.status.CheckUploadName != "private-file" || f.compared+f.downloads+f.disconnects != 0 {
		t.Fatal("stop erased effects, receipt or preset, or touched the provider", got)
	}

	// Restore the normal routes. Only the specific worker observed by the
	// owner can be stopped, not a replacement in the same session and folder.
	f.scope.BaiduScheduleUpload = true
	seen := make(map[string]bool)
	for _, tc := range []struct{ route, provider string }{
		{"schedule", "baidu"}, {"upload-schedule", baiduUploadSchedule}, {"pair-schedule", baiduPairSchedule},
	} {
		t.Run(tc.route, func(t *testing.T) {
			route = tc.route
			worker, end := context.WithCancel(t.Context())
			defer end()
			job := &storageScheduleJob{provider: tc.provider, owner: p, cancel: end, done: make(chan struct{}),
				baiduPairReceiptRevision: strings.Repeat("a", 48),
				status:                   storageScheduleStatus{Active: true, State: "scanning", Rounds: 3, TotalCopied: 7}}
			s.storageSchedule = job
			readJob := func() string {
				w := call(owner, "status", "")
				var view struct {
					StopJob string `json:"stopJob"`
				}
				if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &view) != nil || strings.Contains(w.Body.String(), job.baiduPairReceiptRevision) {
					t.Fatal("invalid stop status", w.Code, w.Body.String())
				}
				return view.StopJob
			}
			first := readJob()
			if len(first) != 64 || first != readJob() || seen[first] {
				t.Fatal("missing or unstable worker selector")
			}
			seen[first] = true
			body := `{"job":"` + first + `"}`
			if call(owner, "stop", "{}").Code != 400 || call(viewer, "stop", body).Code != 403 {
				t.Fatal("unbound stop accepted")
			}
			for _, change := range []string{"session", "identity", "direction", "replacement"} {
				other := *job
				switch change {
				case "session":
					other.owner.Session += "-next"
				case "identity":
					other.owner.IdentityEpoch += "-next"
				case "direction":
					other.provider = baiduPairSchedule
					if tc.provider == baiduPairSchedule {
						other.provider = baiduUploadSchedule
					}
				case "replacement":
					other.baiduPairReceiptRevision = strings.Repeat("b", 48)
				}
				s.storageSchedule = &other
				id := readJob()
				if change == "replacement" {
					if len(id) != 64 || id == first {
						t.Fatal("same-path restart reused selector")
					}
				} else if id != "" {
					t.Fatal("foreign selector disclosed", change)
				}
				if call(owner, "stop", body).Code != 409 || worker.Err() != nil {
					t.Fatal("stale stop reached another worker", change)
				}
			}
			s.storageSchedule = job
			go func() { stopped <- call(owner, "stop", body) }()
			select {
			case <-worker.Done():
			case <-time.After(time.Second):
				t.Fatal("exact job still running")
			}
			select {
			case <-stopped:
				t.Fatal("early stop acknowledgement")
			default:
			}
			s.storageScheduleMu.Lock()
			job.status.Active, job.status.State = false, "check-local"
			close(job.done)
			s.storageScheduleMu.Unlock()
			if w := <-stopped; w.Code != 200 || !strings.Contains(w.Body.String(), `"stopped":true`) {
				t.Fatal("drained job not acknowledged", w.Code)
			}
			if readJob() != "" || call(owner, "stop", body).Code != 409 || job.status.State != "check-local" ||
				job.status.Rounds != 3 || job.status.TotalCopied != 7 || f.compared+f.downloads+f.disconnects != 0 {
				t.Fatal("terminal job or original outcomes changed")
			}
		})
	}
}
