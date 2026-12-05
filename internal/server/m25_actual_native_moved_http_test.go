//go:build happy_m25_native_proof

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

func TestM25ActualMovedNativeHTTPJoin(t *testing.T) {
	base := os.Getenv("HAPPY_M25_HTTP_JOIN_FIXTURE")
	if base == "" {
		t.Fatal("ordered owned fixture required")
	}
	path := filepath.Join(base, "native")
	raw, e := os.ReadFile(filepath.Join(base, "independent-proof.json"))
	if e != nil {
		t.Fatal(e)
	}
	var anchor core.MovedHTTPProofAnchor
	if json.Unmarshal(raw, &anchor) != nil {
		t.Fatal("unreadable independent fixture proof")
	}
	lease, e := core.OpenMovedHTTPReadProof(context.Background(), path, anchor)
	if e != nil {
		t.Fatal(e)
	}
	defer lease.Close()
	s := New(lease.OwnerGateway(), "", "127.0.0.1:46001", nil)
	call := func(method, path string, body io.Reader, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, s.origin+path, body)
		r.Header.Set("Origin", s.origin)
		if c != nil {
			r.AddCookie(c)
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	intent := call("GET", "/api/auth/mode", nil, nil).Result().Cookies()
	if len(intent) == 0 {
		t.Fatal("no actual login intent")
	}
	creds := strings.NewReader(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`)
	login := call("POST", "/api/login", creds, intent[0])
	owners := login.Result().Cookies()
	if login.Code != 200 || len(owners) == 0 {
		t.Fatal("actual normal HTTP login failed", login.Code)
	}
	state := call("GET", "/api/state", nil, owners[0])
	var stamp struct{ SessionStamp string }
	if state.Code != 200 || json.Unmarshal(state.Body.Bytes(), &stamp) != nil || stamp.SessionStamp == "" {
		t.Fatal("ordinary stamped state missing", state.Code)
	}
	id := string(anchor.Move.Plan.Request.Folder)
	asks := 0
	read := func(ctx context.Context, p core.Principal, folder string) (privateFolderNavigationView, error) {
		asks++
		v, e := lease.Read(ctx, p, folder)
		if e != nil {
			return privateFolderNavigationView{}, e
		}
		f := v.View
		out := privateFolderNavigationView{3, v.Generation, privateFolderNavigationRow{f.Folder, f.Name, f.Revision}, f.Parent, []privateFolderNavigationFile{}}
		for _, r := range f.Files {
			out.Files = append(out.Files, privateFolderNavigationFile{privateFolderNavigationRow{r.ID, r.Name, r.Revision}, r.Bytes})
		}
		return out, nil
	}
	request := func(version string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", s.origin+privateFolderNavigationPath+"?parent="+id, body)
		r.AddCookie(owners[0])
		r.Header.Set("X-Happy-Session", stamp.SessionStamp)
		r.Header.Set(privateFolderProtocolHeader, version)
		w := httptest.NewRecorder()
		s.privateFolderNavigation(w, r, read)
		return w
	}
	old := new(privateFolderTestNeverRead)
	if w := request("2", old); w.Code != 409 || old.calls != 0 || asks != 0 {
		t.Fatal("legacy read reached native candidate", w.Code)
	}
	response := request("3", nil)
	var dto privateFolderNavigationView
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &dto) != nil || dto.Generation != anchor.Move.Generation ||
		dto.Folder.ID != id || dto.Parent != string(anchor.Move.Plan.Request.To) || len(dto.Files) != 1 || dto.Files[0].ID != anchor.Published.FileID ||
		dto.Files[0].Bytes != anchor.Published.After.Bytes || dto.Files[0].Name != anchor.Published.After.Name {
		t.Fatal("joined transport/native exact DTO wrong", response.Code)
	}
	mainPath := filepath.Join(path, "state.json")
	indexPath := filepath.Join(path, "private-files-v1", "index.json")
	main, _ := os.ReadFile(mainPath)
	idx, _ := os.ReadFile(indexPath)
	if e = os.WriteFile(indexPath, anchor.Publication, 0600); e != nil {
		t.Fatal(e)
	}
	if w := request("3", nil); w.Code != 503 || strings.Contains(w.Body.String(), dto.Files[0].Name) {
		t.Fatal("rollback leaked view", w.Code)
	}
	raw, e = os.ReadFile(indexPath)
	if e != nil || !bytes.Equal(raw, anchor.Publication) {
		t.Fatal("refusal wrote stale candidate")
	}
	if e = os.WriteFile(indexPath, idx, 0600); e != nil {
		t.Fatal(e)
	}
	logout := call("POST", "/api/logout", strings.NewReader("{}"), owners[0])
	if logout.Code >= 400 {
		t.Fatal("normal HTTP revoke failed", logout.Code)
	}
	if w := request("3", nil); w.Code != 403 || strings.Contains(w.Body.String(), dto.Files[0].Name) {
		t.Fatal("revoked HTTP returned native view", w.Code)
	}
	finalMain, _ := os.ReadFile(mainPath)
	finalIndex, _ := os.ReadFile(indexPath)
	if !bytes.Equal(main, finalMain) || !bytes.Equal(idx, finalIndex) {
		t.Fatal("HTTP changed native catalog bytes")
	}
}
