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
	"net/http/httptrace"
	"os"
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

func TestDLNAHTTPDeviceIdentityAndIndependentStop(t *testing.T) {
	var f *fileServerFixture
	if binary := os.Getenv("HAPPY_DLNA_WITNESS_BINARY"); binary != "" {
		f = nativeDLNAPlayerFixture(t, binary)
	} else {
		f = fileManagementServer(t, nil)
	}
	f.initialize(t)
	alpha := f.publish(t, "alpha.wav", []byte("alpha owned media"), "k-"+strings.Repeat("a", 32))
	bravo := f.publish(t, "bravo.wav", []byte("bravo owned media"), "k-"+strings.Repeat("b", 32))
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	aPort, bPort, failedPort := reserve(), reserve(), reserve()
	aAddress, bAddress := aPort.Addr().String(), bPort.Addr().String()
	const aID = "12345678-1234-1234-1234-123456789abc"
	const bID = "12345678-1234-1234-1234-123456789abd"
	const failedID = "12345678-1234-1234-1234-123456789abe"
	a := core.DLNADraft{Name: "alpha", Selections: []core.DLNASelection{{FileID: alpha.ID, Revision: alpha.Revision, SHA256: alpha.SHA256, Title: "Alpha", MIME: "audio/wav"}}, Config: dlnaservice.Config{DeviceID: aID, FriendlyName: "Alpha", HTTPListen: aAddress}}
	b := core.DLNADraft{Name: "bravo", Selections: []core.DLNASelection{{FileID: bravo.ID, Revision: bravo.Revision, SHA256: bravo.SHA256, Title: "Bravo", MIME: "audio/wav"}}, Config: dlnaservice.Config{DeviceID: strings.ToUpper(aID), FriendlyName: "Bravo", HTTPListen: bAddress}}
	review := func(route string, body any) core.DLNAReview {
		t.Helper()
		r := f.json(t, route, body)
		var got core.DLNAReview
		if r.status != 200 || json.Unmarshal(r.body, &got) != nil || got.ID == "" {
			t.Fatalf("review %d %s", r.status, r.body)
		}
		return got
	}
	execute := func(r core.DLNAReview, key string) {
		t.Helper()
		res := f.json(t, "/api/dlna/execute", map[string]any{"planId": r.ID, "digest": r.Digest, "key": key, "confirm": true})
		if res.status != 200 {
			t.Fatalf("execute %d %s", res.status, res.body)
		}
	}
	receipt := func(r core.DLNAReview, status string) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for time.Now().Before(until) {
			reply := f.json(t, "/api/dlna/receipt", map[string]string{"planId": r.ID, "digest": r.Digest})
			var j core.Job
			if reply.status != 200 || json.Unmarshal(reply.body, &j) != nil ||
				j.Operation != r.Operation || j.Service != r.Name || j.PlanID != r.ID || j.Digest != r.Digest {
				t.Fatalf("original receipt %d %s", reply.status, reply.body)
			}
			if j.Status == status {
				return
			}
			if j.Status != "running" {
				t.Fatalf("unexpected terminal receipt: %+v", j)
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("original receipt did not become %s", status)
	}
	// Unconfirmed previews do not reserve the public device identity.
	_ = review("/api/dlna/preview", b)
	_ = aPort.Close()
	execute(review("/api/dlna/preview", a), "uuid-start-alpha")
	status := dlnaHTTPStatus(t, f, a.Name, "listening")
	b.Version = status.Version
	duplicate := f.json(t, "/api/dlna/preview", b)
	if duplicate.status != http.StatusConflict || strings.TrimSpace(string(duplicate.body)) != `{"code":"dlna_device_in_use"}` {
		t.Fatalf("duplicate advertised device: %d %s", duplicate.status, duplicate.body)
	}

	b.Config.DeviceID = bID
	_ = bPort.Close()
	execute(review("/api/dlna/preview", b), "uuid-start-bravo")
	status = dlnaHTTPStatus(t, f, b.Name, "listening")
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	player := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	read := func(addr, path, want string, code int) net.Conn {
		t.Helper()
		var received net.Conn
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { received = info.Conn },
		}), "GET", "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code == http.StatusPartialContent {
			req.Header.Set("Range", "bytes=0-4")
		}
		resp, err := player.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != code || !strings.Contains(string(data), want) || received == nil {
			t.Fatalf("media on %s: %d %q %v", addr, resp.StatusCode, data, err)
		}
		return received
	}
	read(aAddress, "/description.xml", "<UDN>uuid:"+aID+"</UDN>", http.StatusOK)
	read(bAddress, "/description.xml", "<UDN>uuid:"+bID+"</UDN>", http.StatusOK)
	bConn := read(bAddress, "/media/"+bravo.ID, "bravo", http.StatusPartialContent)
	stop := review("/api/dlna/stop-preview", map[string]any{"name": a.Name, "version": status.Version})
	execute(stop, "uuid-stop-alpha")
	receipt(stop, "succeeded")
	status = dlnaHTTPStatus(t, f, a.Name, "stopped")
	if old, err := player.Get("http://" + aAddress + "/media/" + alpha.ID); err == nil {
		old.Body.Close()
		t.Fatal("A was reachable after its exact stop receipt")
	}
	if retained := read(bAddress, "/media/"+bravo.ID, "bravo", http.StatusPartialContent); retained != bConn {
		t.Fatal("stopping A closed the already-open HTTP transport for B")
	}
	a.Version = status.Version
	a.Config.DeviceID = strings.ToUpper(aID)
	execute(review("/api/dlna/preview", a), "uuid-restart-alpha")
	status = dlnaHTTPStatus(t, f, a.Name, "listening")
	read(aAddress, "/description.xml", "<UDN>uuid:"+aID+"</UDN>", http.StatusOK)

	// A real bind failure must relinquish the UUID, not leave a reservation
	// attached to its durable enabled-but-failed record.
	d := b
	d.Name, d.Version = "failed-bind", status.Version
	d.Config.DeviceID, d.Config.HTTPListen = failedID, failedPort.Addr().String()
	startFailed := review("/api/dlna/preview", d)
	execute(startFailed, "uuid-failed-bind")
	receipt(startFailed, "failed")
	status = dlnaHTTPStatus(t, f, d.Name, "failed")
	_ = failedPort.Close()
	d.Name, d.Version = "after-failed-bind", status.Version
	execute(review("/api/dlna/preview", d), "uuid-after-bind-failure")
	dlnaHTTPStatus(t, f, d.Name, "listening")
	read(d.Config.HTTPListen, "/description.xml", "<UDN>uuid:"+failedID+"</UDN>", http.StatusOK)
}
