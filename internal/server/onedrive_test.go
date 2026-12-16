package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/onedrive"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOneDriveReadOnlyRouteRequiresRealTLSAndManagementLogin(t *testing.T) {
	old := setup(t)
	s, e := NewWithOrigin(old.gateway, "secret-local-token", "https://manage.test:16666", nil)
	if e != nil {
		t.Fatal(e)
	}
	const path = "/api/onedrive/oauth/callback"
	for _, x := range []struct {
		target string
		status int
	}{
		{"http://manage.test:16666" + path, 403},
		{"https://other.test:16666" + path, 403},
		{"https://manage.test:16666" + path + "?code=not-in-response&state=nope", 200},
		{"https://manage.test:16666/api/onedrive/status", 401},
	} {
		r := httptest.NewRequest("GET", x.target, nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != x.status || strings.Contains(w.Body.String(), "not-in-response") {
			t.Fatalf("unexpected boundary %d %s", w.Code, w.Body.String())
		}
	}
}

func TestOneDriveEnrolledManagementJourney(t *testing.T) {
	base := enrolledFixture(t)
	const origin = "https://manage.test:16666"
	const token = "one-drive-fixture-token"
	data := []byte("真实文件 fixture\n")
	var calls atomic.Int32
	var failSecond, fileChanged, fileMoved, updateDuringRead, moveDuringRead atomic.Bool
	var contentRequests atomic.Int32
	secondData := []byte("second verified file\n")
	content := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		contentRequests.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || (r.URL.Path != "/content" && r.URL.Path != "/second") {
			t.Error("wrong content origin header")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/second" {
			if failSecond.Load() {
				w.WriteHeader(503)
				return
			}
			_, _ = w.Write(secondData)
			return
		}
		// The original metadata was already checked when content was admitted;
		// publish a newer version or move during that ordinary read.
		if updateDuringRead.Swap(false) {
			fileChanged.Store(true)
		}
		if moveDuringRead.Swap(false) {
			fileMoved.Store(true)
		}
		_, _ = w.Write(data)
	}))
	defer content.Close()
	var challenge string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/consumers/oauth2/v2.0/token" {
			if e := r.ParseForm(); e != nil {
				t.Error(e)
				w.WriteHeader(400)
				return
			}
			sha := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Method != "POST" || r.Form.Get("code") != "fixture-code" || r.Form.Get("scope") != "Files.Read" || base64.RawURLEncoding.EncodeToString(sha[:]) != challenge {
				t.Error("bad OAuth exchange")
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","scope":"Files.Read","expires_in":3600}`, token)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != "GET" {
			t.Error("Graph request was not read-only authorized")
			w.WriteHeader(403)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
		case "folder":
			fmt.Fprint(w, `{"id":"folder","name":"已批目录","folder":{},"parentReference":{"driveId":"drive","id":"root"}}`)
		case "folder/children":
			fmt.Fprintf(w, `{"value":[{"id":"file","name":"中文文件.txt","file":{},"eTag":"one","size":%d,"parentReference":{"driveId":"drive","id":"folder"}},{"id":"second","name":"次文件.txt","file":{},"eTag":"two","size":%d,"parentReference":{"driveId":"drive","id":"folder"}}]}`, len(data), len(secondData))
		case "child":
			fmt.Fprint(w, `{"id":"child","name":"Child","folder":{},"parentReference":{"driveId":"drive","id":"folder"}}`)
		case "child/children":
			fmt.Fprintf(w, `{"value":[{"id":"file","name":"中文文件.txt","file":{},"eTag":"one","size":%d,"parentReference":{"driveId":"drive","id":"child"}}]}`, len(data))
		case "file":
			tag, parent := "one", "folder"
			if fileChanged.Load() {
				tag = "new-version"
			}
			if fileMoved.Load() {
				parent = "child"
			}
			fmt.Fprintf(w, `{"id":"file","name":"中文文件.txt","file":{},"eTag":%q,"size":%d,"parentReference":{"driveId":"drive","id":%q}}`, tag, len(data), parent)
		case "second":
			fmt.Fprintf(w, `{"id":"second","name":"次文件.txt","file":{},"eTag":"two","size":%d,"parentReference":{"driveId":"drive","id":"folder"}}`, len(secondData))
		case "second/content":
			http.Redirect(w, r, content.URL+"/second?test=fixture", 302)
		case "file/content":
			http.Redirect(w, r, content.URL+"/content?test=fixture", 302)
		default:
			t.Error("unexpected fixture endpoint")
			w.WriteHeader(404)
		}
	}))
	defer provider.Close()
	u, _ := url.Parse(provider.URL)
	tp := provider.Client().Transport
	oauth, e := onedrive.NewPersonalOAuth("fixture-app", "fixture-secret", origin+"/api/onedrive/oauth/callback", funcTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "login.microsoftonline.com" {
			return nil, fmt.Errorf("wrong OAuth origin")
		}
		x := r.Clone(r.Context())
		x.URL.Host = u.Host
		x.Host = ""
		return tp.RoundTrip(x)
	}))
	if e != nil {
		t.Fatal(e)
	}
	newServer := func() *Server {
		s, e := NewWithOrigin(base.gateway, "", origin, nil)
		if e != nil {
			t.Fatal(e)
		}
		c, e := onedrive.NewConnection(oauth, onedrive.Config{GraphBase: provider.URL + "/v1.0", DownloadOrigin: content.URL, GraphTransport: tp, DownloadTransport: content.Client().Transport, DriveID: "drive", FolderID: "folder"})
		if e != nil {
			t.Fatal(e)
		}
		if e = s.ConfigureOneDrive(c); e != nil {
			t.Fatal(e)
		}
		return s
	}
	request := func(s *Server, method, path, jsonBody, stamp string, cookie *http.Cookie) *httptest.ResponseRecorder {
		var r *http.Request
		if method == "POST" {
			r = httptest.NewRequest(method, origin+path, strings.NewReader(jsonBody))
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, origin+path, nil)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	login := func(s *Server) (*http.Cookie, string) {
		mode := request(s, "GET", "/api/auth/mode", "", "", nil)
		login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, "", mode.Result().Cookies()[0])
		if login.Code != 200 {
			t.Fatalf("local login rejected: %d %s", login.Code, login.Body.String())
		}
		cookie := login.Result().Cookies()[0]
		profile := request(s, "GET", "/api/account/me", "", "", cookie)
		var me struct{ Session struct{ Stamp string } }
		if json.Unmarshal(profile.Body.Bytes(), &me) != nil || len(me.Session.Stamp) != 64 {
			t.Fatal("missing management stamp")
		}
		return cookie, me.Session.Stamp
	}
	s := newServer()
	cookie, stamp := login(s)
	if w := request(s, "POST", "/api/onedrive/connect", `{}`, "", cookie); w.Code != 401 {
		t.Fatal("missing session stamp was allowed")
	}
	w := request(s, "POST", "/api/onedrive/connect", `{}`, stamp, cookie)
	var link struct{ AuthorizationURL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &link) != nil {
		t.Fatalf("no consent link %d %s", w.Code, w.Body.String())
	}
	consent, _ := url.Parse(link.AuthorizationURL)
	challenge = consent.Query().Get("code_challenge")
	w = request(s, "GET", "/api/onedrive/oauth/callback?code=fixture-code&state="+url.QueryEscape(consent.Query().Get("state")), "", "", nil)
	if w.Code != 200 || calls.Load() != 0 || strings.Contains(w.Body.String(), "fixture-code") {
		t.Fatal("callback leaked or contacted provider")
	}
	w = request(s, "POST", "/api/onedrive/confirm", `{}`, stamp, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "已批目录") {
		t.Fatalf("confirm failed %d %s", w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/onedrive/list", `{}`, stamp, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "中文文件.txt") {
		t.Fatalf("list failed %d %s", w.Code, w.Body.String())
	}
	read := onedrive.ReadReview{
		Folder:   w.Header().Get("X-Happy-OneDrive-Folder"),
		Revision: w.Header().Get("X-Happy-OneDrive-Read-Revision"),
	}
	var listed struct{ Entries []onedrive.Entry }
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil || len(listed.Entries) != 2 || len(listed.Entries[0].Revision) != 64 {
		t.Fatalf("missing revisions: %v %+v", err, listed)
	}
	exportBody, _ := json.Marshal(listed)
	w = request(s, "POST", "/api/onedrive/export", string(exportBody), stamp, cookie)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("X-Happy-SHA256") != fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) || w.Header().Get("Location") != "" {
		t.Fatalf("export rejected: %d %s", w.Code, w.Body.String())
	}
	z, e := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if e != nil || len(z.File) != 3 || z.File[0].Name != "01-中文文件.txt" || z.File[1].Name != "02-次文件.txt" || z.File[2].Name != "manifest.json" {
		t.Fatalf("invalid archive: %v %+v", e, z)
	}
	for i, want := range [][]byte{data, secondData} {
		f, e := z.File[i].Open()
		if e != nil {
			t.Fatal(e)
		}
		got, e := io.ReadAll(f)
		f.Close()
		if e != nil || !bytes.Equal(got, want) {
			t.Fatalf("archive member %d: %v %q", i, e, got)
		}
	}
	failSecond.Store(true)
	w = request(s, "POST", "/api/onedrive/export", string(exportBody), stamp, cookie)
	if w.Code != 502 || w.Header().Get("Content-Type") == "application/zip" || w.Header().Get("X-Happy-SHA256") != "" {
		t.Fatal("partial archive was offered")
	}
	failSecond.Store(false)
	stale := listed
	stale.Entries = append([]onedrive.Entry(nil), listed.Entries...)
	stale.Entries[1].Revision = strings.Repeat("a", 64)
	staleBody, _ := json.Marshal(stale)
	w = request(s, "POST", "/api/onedrive/export", string(staleBody), stamp, cookie)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "onedrive_file_changed") || w.Header().Get("X-Happy-SHA256") != "" {
		t.Fatalf("changed revision allowed %d %s", w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/onedrive/download", `{"itemId":"file"}`, stamp, cookie)
	if w.Code != 200 || sha256.Sum256(w.Body.Bytes()) != sha256.Sum256(data) || w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Location") != "" {
		t.Fatal("bytes or download policy mismatch")
	}
	const reviewedPath = "/api/onedrive/download-reviewed"
	if read.Folder != "folder" || !read.Valid() {
		t.Fatal("no exact owner listing review")
	}
	fetchReviewed := func(review onedrive.ReadReview, selected onedrive.Entry, tracked string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"review": review, "entry": selected})
		if err != nil {
			t.Fatal(err)
		}
		return request(s, "POST", reviewedPath, string(body), tracked, cookie)
	}
	selected := listed.Entries[0]
	verified := fetchReviewed(read, selected, stamp)
	if verified.Code != 200 || !bytes.Equal(verified.Body.Bytes(), data) ||
		verified.Header().Get("X-Happy-SHA256") != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("reviewed current bytes failed: %d %s", verified.Code, verified.Body.String())
	}
	unchangedContent := contentRequests.Load()
	fileChanged.Store(true)
	changed := fetchReviewed(read, selected, stamp)
	fileChanged.Store(false)
	fileMoved.Store(true) // The item is still authorized, but no longer in the listed folder.
	moved := fetchReviewed(read, selected, stamp)
	fileMoved.Store(false)
	if changed.Code != 409 || moved.Code != 409 || contentRequests.Load() != unchangedContent ||
		changed.Header().Get("X-Happy-SHA256") != "" || moved.Header().Get("X-Happy-SHA256") != "" {
		t.Fatal("an unreviewed version or parent reached content or offered bytes", changed.Code, moved.Code)
	}
	updateDuringRead.Store(true)
	tardyUpdate := fetchReviewed(read, selected, stamp)
	fileChanged.Store(false)
	moveDuringRead.Store(true)
	tardyMove := fetchReviewed(read, selected, stamp)
	fileMoved.Store(false)
	if tardyUpdate.Code != 409 || tardyMove.Code != 409 ||
		tardyUpdate.Header().Get("X-Happy-SHA256") != "" || tardyMove.Header().Get("X-Happy-SHA256") != "" ||
		tardyUpdate.Header().Get("Content-Type") == "application/octet-stream" ||
		tardyMove.Header().Get("Content-Type") == "application/octet-stream" ||
		bytes.Equal(tardyUpdate.Body.Bytes(), data) || bytes.Equal(tardyMove.Body.Bytes(), data) ||
		contentRequests.Load() != unchangedContent+2 {
		t.Fatal("a file changed after content admission escaped the final metadata check", tardyUpdate.Code, tardyMove.Code)
	}
	before := calls.Load()
	otherFolder := read
	otherFolder.Folder = "child"
	if w := fetchReviewed(otherFolder, selected, stamp); w.Code != 409 || calls.Load() != before {
		t.Fatal("a folder without its own reviewed listing reached Graph", w.Code)
	}
	if w := fetchReviewed(read, selected, strings.Repeat("f", 64)); w.Code != 401 || calls.Load() != before {
		t.Fatal("noncurrent owner session reached Graph", w.Code)
	}
	w = request(s, "POST", "/api/onedrive/narrow", `{"itemId":"child"}`, stamp, cookie)
	if w.Code != 200 {
		t.Fatal("owner could not narrow the owned folder", w.Code, w.Body.String())
	}
	before = calls.Load()
	if w := fetchReviewed(read, selected, stamp); w.Code != 409 || calls.Load() != before {
		t.Fatal("old reviewed row reached the replacement scope", w.Code)
	}
	fileMoved.Store(true)
	w = request(s, "POST", "/api/onedrive/list", `{}`, stamp, cookie)
	childReview := onedrive.ReadReview{
		Folder:   w.Header().Get("X-Happy-OneDrive-Folder"),
		Revision: w.Header().Get("X-Happy-OneDrive-Read-Revision"),
	}
	var childList struct{ Entries []onedrive.Entry }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &childList) != nil || len(childList.Entries) != 1 ||
		childReview.Folder != "child" || !childReview.Valid() || childReview.Revision == read.Revision {
		t.Fatal("new owned scope was not listed with its own review", w.Code, w.Body.String())
	}
	if w := fetchReviewed(childReview, childList.Entries[0], stamp); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatal("fresh explicit download in the narrower folder failed", w.Code)
	}
	fileMoved.Store(false)
	w = request(s, "POST", "/api/onedrive/disconnect", `{}`, stamp, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"connected":false`) {
		t.Fatalf("disconnect failed %d %s", w.Code, w.Body.String())
	}
	n := calls.Load()
	if w := fetchReviewed(read, selected, stamp); w.Code != 409 || calls.Load() != n {
		t.Fatal("disconnected reviewed route reached Graph", w.Code)
	}
	restarted := newServer()
	second, secondStamp := login(restarted)
	for _, path := range []string{"/api/onedrive/list", "/api/onedrive/download"} {
		w = request(restarted, "POST", path, `{"itemId":"file"}`, secondStamp, second)
		if w.Code != 409 {
			t.Fatalf("restarted route allowed disconnected access: %d %s", w.Code, w.Body.String())
		}
	}
	w = request(restarted, "POST", "/api/onedrive/export", string(exportBody), secondStamp, second)
	if w.Code != 409 || w.Header().Get("X-Happy-SHA256") != "" {
		t.Fatal("restarted route allowed old export")
	}
	if calls.Load() != n {
		t.Fatal("restarted disconnected server contacted provider")
	}
}

type funcTransport func(*http.Request) (*http.Response, error)

func (f funcTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
