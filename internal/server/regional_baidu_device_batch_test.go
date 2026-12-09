package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

type regionalBaiduDeviceBatchFixture struct {
	regionalRouteFixture
	owner            string
	items            []cloudstorage.BaiduDeviceBatchItem
	body             []byte
	previews, writes int
	expireAuthority  func()
}

var deviceBatchFixtureTicket = base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func (*regionalBaiduDeviceBatchFixture) Status(string) cloudstorage.BrowserStatus {
	return cloudstorage.BrowserStatus{Directory: true, BaiduUpload: true, BaiduScheduleUpload: true, Folder: "/approved"}
}

func (f *regionalBaiduDeviceBatchFixture) PrepareBaiduDeviceBatch(owner string, items []cloudstorage.BaiduDeviceBatchItem) (cloudstorage.BaiduDeviceBatchReview, error) {
	f.previews++
	f.owner, f.items = owner, items
	return cloudstorage.BaiduDeviceBatchReview{Review: deviceBatchFixtureTicket, Folder: "/approved", Items: items}, nil
}

func (f *regionalBaiduDeviceBatchFixture) CommitBaiduDeviceBatch(ctx context.Context, owner, ticket string, body []byte, authorize func(context.Context) error) (cloudstorage.BaiduDeviceBatchReceipt, error) {
	if owner != f.owner || ticket != deviceBatchFixtureTicket {
		return cloudstorage.BaiduDeviceBatchReceipt{}, cloudstorage.ErrScope
	}
	if err := authorize(ctx); err != nil {
		return cloudstorage.BaiduDeviceBatchReceipt{}, err
	}
	if f.expireAuthority != nil {
		f.expireAuthority()
		return cloudstorage.BaiduDeviceBatchReceipt{Rows: []cloudstorage.BaiduDeviceBatchRow{{Name: "must-not-be-disclosed"}}}, authorize(ctx)
	}
	f.writes++
	f.body = append([]byte(nil), body...)
	sum := sha256.Sum256(body)
	return cloudstorage.BaiduDeviceBatchReceipt{Rows: []cloudstorage.BaiduDeviceBatchRow{
		{Name: f.items[0].Name, Status: "stored", ID: "123", SHA256: hex.EncodeToString(sum[:])},
	}}, nil
}

func TestRegionalBaiduDeviceBatchHTTPBoundaries(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	owner := login.Result().Cookies()[0]
	stamp := s.sessionStamp(s.sessions[owner.Value].principal)
	s.requireTLS = true
	s.origin = "https://127.0.0.1:16666"
	backend := &regionalBaiduDeviceBatchFixture{}
	s.regionalStorage = map[string]regionalStorageProvider{"baidu": backend}
	call := func(method, action, body, media string, change func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, s.origin+"/api/cloud-storage/baidu/device-batch/"+action, strings.NewReader(body))
		r.AddCookie(owner)
		r.Header.Set("X-Happy-Session", stamp)
		r.Header.Set("Origin", s.origin)
		r.Header.Set("Content-Type", media)
		if action == "commit" {
			r.Header.Set("X-Happy-Upload-Review", deviceBatchFixtureTicket)
		}
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	const binary = "application/octet-stream"
	const mediaJSON = "application/json"
	const original = "owned local bytes"
	digest := sha256.Sum256([]byte(original))
	manifest := `{"items":[{"name":"owned.txt","size":17,"sha256":"` + hex.EncodeToString(digest[:]) + `"}]}`
	if w := call("GET", "preview", "", mediaJSON, nil); w.Code != 405 {
		t.Fatal("GET reached preparation", w.Code)
	}
	if w := call("POST", "preview", `{"items":[{"Name":"owned.txt","size":4,"sha256":"abc"}]}`, mediaJSON, nil); w.Code != 400 {
		t.Fatal("aliased nested approval was admitted", w.Code)
	}
	if w := call("POST", "preview", manifest, mediaJSON, func(r *http.Request) { r.Header.Del("X-Happy-Session") }); w.Code != 401 {
		t.Fatal("missing session was admitted", w.Code)
	}
	if backend.previews != 0 {
		t.Fatal("refused preparation reached the backend")
	}
	w := call("POST", "preview", manifest, mediaJSON, nil)
	var prepared cloudstorage.BaiduDeviceBatchReview
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &prepared) != nil || prepared.Folder != "/approved" ||
		prepared.Review != deviceBatchFixtureTicket || len(prepared.Items) != 1 || prepared.Items[0].Name != "owned.txt" ||
		backend.previews != 1 || backend.writes != 0 {
		t.Fatalf("unexpected read-only preview: %d %s", w.Code, w.Body.String())
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Add("X-Happy-Upload-Review", deviceBatchFixtureTicket) },
		func(r *http.Request) { r.Header.Set("X-Happy-Upload-Review", strings.Repeat("A", 42)+"B") },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.ContentLength++ },
	} {
		if w := call("POST", "commit", original, binary, mutate); w.Code != 400 {
			t.Fatalf("invalid upload envelope was admitted: %d %s", w.Code, w.Body.String())
		}
	}
	if backend.writes != 0 {
		t.Fatal("refused envelopes reached provider")
	}
	w = call("POST", "commit", original, binary, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), hex.EncodeToString(digest[:])) || string(backend.body) != original || backend.writes != 1 {
		t.Fatalf("unexpected commit response: %d %s", w.Code, w.Body.String())
	}
	backend.expireAuthority = func() { s.mu.Lock(); delete(s.sessions, owner.Value); s.mu.Unlock() }
	w = call("POST", "commit", original, binary, nil)
	if w.Code != 401 || strings.Contains(w.Body.String(), "must-not-be-disclosed") || backend.writes != 1 {
		t.Fatalf("lost owner received a receipt or caused a write: %d %s", w.Code, w.Body.String())
	}
}
