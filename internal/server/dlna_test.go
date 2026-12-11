package server

import (
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dlnaservice"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func dlnaHTTPStatus(t *testing.T, f *fileServerFixture, name, want string) core.DLNAStatus {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		r := f.call(t, "GET", "/api/dlna/status", nil, "")
		var status core.DLNAStatus
		if r.status != 200 || json.Unmarshal(r.body, &status) != nil {
			t.Fatalf("status %d %s", r.status, r.body)
		}
		for _, s := range status.Services {
			if s.Name == name && s.Runtime == want {
				return status
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("DLNA HTTP status not ready", want)
	return core.DLNAStatus{}
}
func TestDLNAHTTPRealOwnerShareConfirmBrowseRangeStop(t *testing.T) {
	f := fileManagementServer(t, nil)
	f.initialize(t)
	item := f.publish(t, "owned-audio.wav", []byte("owned HTTP media 0123456789"), "k-"+strings.Repeat("c", 32))
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	l.Close()
	draft := core.DLNADraft{Name: "shared-audio", Selections: []core.DLNASelection{{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256, Title: "Owned audio", MIME: "audio/wav"}}, Config: dlnaservice.Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned audio", HTTPListen: address}}
	r := f.json(t, "/api/dlna/preview", draft)
	var review core.DLNAReview
	if r.status != 200 || json.Unmarshal(r.body, &review) != nil {
		t.Fatalf("preview %d %s", r.status, r.body)
	}
	if r = f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "dlna-http-start"}); r.status != 400 {
		t.Fatalf("missing confirm %d", r.status)
	}
	r = f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "dlna-http-start", "confirm": true})
	if r.status != 200 {
		t.Fatalf("execute %d %s", r.status, r.body)
	}
	status := dlnaHTTPStatus(t, f, draft.Name, "listening")
	// A delayed request to discard the original review must not stop a
	// successful share. Continue below with the ordinary media read and
	// separately reviewed Stop using this same authorized owner.
	r = f.json(t, "/api/dlna/cancel", map[string]string{"planId": review.ID})
	if r.status != http.StatusNotFound || strings.TrimSpace(string(r.body)) != `{"code":"plan_missing"}` {
		t.Fatalf("consumed review was still cancellable: %d %s", r.status, r.body)
	}
	req, _ := http.NewRequest("GET", "http://"+address+"/media/"+item.ID, nil)
	req.Header.Set("Range", "bytes=0-4")
	resp, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || string(body) != "owned" {
		t.Fatalf("range %d %q", resp.StatusCode, body)
	}
	r = f.json(t, "/api/dlna/stop-preview", map[string]any{"name": draft.Name, "version": status.Version})
	if r.status != 200 || json.Unmarshal(r.body, &review) != nil {
		t.Fatalf("stop preview %d %s", r.status, r.body)
	}
	r = f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "dlna-http-stop", "confirm": true})
	if r.status != 200 {
		t.Fatalf("stop %d %s", r.status, r.body)
	}
	dlnaHTTPStatus(t, f, draft.Name, "stopped")
	r = f.json(t, "/api/dlna/receipt", map[string]string{"planId": review.ID, "digest": review.Digest, "key": "dlna-http-stop"})
	var receipt core.Job
	if r.status != 400 {
		t.Fatalf("receipt accepted execution key %d %s", r.status, r.body)
	}
	r = f.json(t, "/api/dlna/receipt", map[string]string{"planId": review.ID, "digest": review.Digest})
	if r.status != 200 || json.Unmarshal(r.body, &receipt) != nil || receipt.Status != "succeeded" {
		t.Fatalf("detached keyless receipt %d %s", r.status, r.body)
	}

}
func TestDLNAHTTPClosedRoutesAndManagementSession(t *testing.T) {
	f := fileManagementServer(t, nil)
	for _, tc := range []struct {
		path, method, media, body string
		want                      int
	}{{"/api/dlna/status?x=1", "GET", "", "", 400}, {"/api/dlna/%73tatus", "GET", "", "", 400}, {"/api/dlna/status", "HEAD", "", "", 405}, {"/api/dlna/unknown", "POST", "application/json", "{}", 404}, {"/api/dlna/execute", "POST", "text/plain", "{}", 415}, {"/api/dlna/execute", "POST", "application/json", `{"planId":"x","digest":"x","key":"abc","confirm":false}`, 400}, {"/api/dlna/cancel", "POST", "application/json", `{"planId":"x","planId":"x"}`, 400}, {"/api/dlna/cancel", "POST", "application/json", `{"planId":null}`, 400}} {
		r := f.call(t, tc.method, tc.path, []byte(tc.body), tc.media)
		if r.status != tc.want {
			t.Fatalf("%+v status %d %s", tc, r.status, r.body)
		}
	}
	stamp := f.stamp
	f.stamp = ""
	if r := f.call(t, "GET", "/api/dlna/status", nil, ""); r.status != 401 {
		t.Fatalf("missing stamp %d", r.status)
	}
	f.stamp = stamp
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/dlna/cancel", strings.NewReader(`{"planId":"x"}`))
	req.Header.Set("Origin", "http://attacker.invalid")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Happy-Session", stamp)
	req.AddCookie(f.cookie)
	if r := f.send(t, req); r.status != 403 {
		t.Fatalf("cross-origin %d", r.status)
	}
}

func TestDLNAHTTPStorageDenialsAreTypedAndSanitized(t *testing.T) {
	for _, tc := range []struct {
		err, code string
		status    int
	}{
		{"dlna_state_space_low", "dlna_state_space_low", http.StatusInsufficientStorage},
		{"dlna_state_space_unavailable", "dlna_state_space_unavailable", http.StatusServiceUnavailable},
		{"dlna_media_space_low", "dlna_media_space_low", http.StatusInsufficientStorage},
		{"dlna_media_space_unavailable", "dlna_media_space_unavailable", http.StatusServiceUnavailable},
		{"private unclassified storage I/O error", "dlna_unavailable", http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		dlnaError(rec, errors.New(tc.err))
		if rec.Code != tc.status || rec.Body.String() != `{"code":"`+tc.code+`"}` {
			t.Errorf("denial: got %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
		}
	}
}
