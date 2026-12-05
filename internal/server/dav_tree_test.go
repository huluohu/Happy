package server

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

func TestWebDAVHTTPSOwnerRegisteredNestedRead(t *testing.T) {
	var hits atomic.Int32
	const payload = "确认：完整文件\x00"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/owned/年度/Q4/" && r.Method == "PROPFIND" && r.Header.Get("Depth") == "1" {
			w.WriteHeader(207)
			root := r.URL.EscapedPath()
			fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>%sreport.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, root, root)
			return
		}
		if r.URL.Path == "/owned/年度/Q4/report.txt" && r.Method == http.MethodGet {
			fmt.Fprint(w, payload)
			return
		}
		t.Errorf("unexpected owned provider request: %s %s", r.Method, r.URL.EscapedPath())
		w.WriteHeader(404)
	}))
	defer provider.Close()
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	_, port, _ := net.SplitHostPort(s.host)
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	registry, err := core.OpenNativeDAVRegistry(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureDAVRegistry(registry); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	preview := owner.call(t, davRegistryPreviewPath, map[string]any{"collection": provider.URL + "/owned/", "caPEM": string(ca), "privateLan": false})
	var plan davRegistryView
	if preview.status != 200 || json.Unmarshal(preview.body, &plan) != nil || plan.ID == "" {
		t.Fatal("registration preview", preview.status, string(preview.body))
	}
	if reply := owner.call(t, davRegistryCommitPath, map[string]any{"planId": plan.ID, "confirm": true}); reply.status != 200 || hits.Load() != 0 {
		t.Fatal("registration should remain offline", reply.status, string(reply.body), hits.Load())
	}
	folder := []string{"年度", "Q4"}
	if reply := anon.call(t, davFilesBrowsePath, map[string]any{"folder": folder}); reply.status != 403 {
		t.Fatal("anonymous list", reply.status, string(reply.body))
	}
	for _, body := range []any{
		json.RawMessage(`{"folder":["年度"],"folder":["Q4"]}`),
		json.RawMessage(`{"Folder":["年度"]}`),
		map[string]any{"folder": []string{"年度", ".."}},
		map[string]any{"folder": []string{"%252f"}},
		map[string]any{"folder": []string{}},
	} {
		if reply := owner.call(t, davFilesBrowsePath, body); reply.status != 400 {
			t.Fatal("reject ambiguous folder", reply.status, string(reply.body))
		}
	}
	if hits.Load() != 0 {
		t.Fatal("rejected choices reached provider", hits.Load())
	}
	reply := owner.call(t, davFilesBrowsePath, map[string]any{"folder": folder})
	var items []davsource.Entry
	if reply.status != 200 || json.Unmarshal(reply.body, &items) != nil || len(items) != 1 || items[0] != (davsource.Entry{Name: "report.txt"}) {
		t.Fatal("list", reply.status, string(reply.body))
	}
	reply = owner.call(t, davFilesDownloadPath, map[string]any{"folder": folder, "name": items[0].Name})
	if reply.status != 200 || string(reply.body) != payload || hits.Load() != 2 {
		t.Fatal("exact download", reply.status, strings.TrimSpace(string(reply.body)), hits.Load())
	}
}

func TestWebDAVNativeCatalogSwitchCancelsOldReadAndDoesNotFallback(t *testing.T) {
	const folderPayload = `{"folder":["reports","Q4"],"name":"audit.txt"}`
	var hold atomic.Bool
	var hitsA, hitsB atomic.Int32
	oldInFlight := make(chan struct{}, 1)
	peer := func(mark string, old bool) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/archive/reports/Q4/audit.txt" {
				t.Errorf("unexpected source method or path: %s %s", r.Method, r.URL.EscapedPath())
				w.WriteHeader(400)
				return
			}
			if old {
				hitsA.Add(1)
				if hold.Load() {
					oldInFlight <- struct{}{}
					<-r.Context().Done()
					return
				}
			} else {
				hitsB.Add(1)
			}
			fmt.Fprint(w, mark)
		}))
	}
	a, b := peer("first source", true), peer("second source", false)
	defer a.Close()
	defer b.Close()
	s, owner, other := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	_, port, _ := net.SplitHostPort(s.host)
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reg, err := core.OpenNativeDAVRegistry(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	first, err := reg.Prepare(a.URL+"/archive/", a.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = reg.Publish(first); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureDAVFiles(first.Collection, a.Certificate(), nil, false); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureDAVRegistry(reg); err != nil {
		t.Fatal(err)
	}
	const base = "/api/files/dav-source/registry/catalog"
	type view struct {
		Active  string
		Sources []struct{ ID, Collection string }
	}
	get := func(path string, payload any, want int) []byte {
		t.Helper()
		r := owner.call(t, base+path, payload)
		if r.status != want {
			t.Fatalf("catalog %s status=%d want=%d: %s", path, r.status, want, r.body)
		}
		return r.body
	}
	if r := other.call(t, base, nil); r.status != 403 {
		t.Fatal("anonymous status", r.status)
	}
	var before view
	if json.Unmarshal(get("", nil, 200), &before) != nil || len(before.Sources) != 1 || before.Active != before.Sources[0].ID {
		t.Fatal("first inventory", before)
	}
	preview := func(body any) string {
		t.Helper()
		var review struct{ ID string }
		raw := get("/preview", body, 200)
		if json.Unmarshal(raw, &review) != nil || review.ID == "" {
			t.Fatal("no review", string(raw))
		}
		return review.ID
	}
	commit := func(id string, confirm bool, status int) []byte {
		return get("/commit", map[string]any{"planId": id, "confirm": confirm}, status)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Certificate().Raw})
	id := preview(map[string]any{"operation": "add", "collection": b.URL + "/archive/", "caPEM": string(ca), "privateLan": false})
	commit(id, false, 400)
	commit(id, true, 200)
	var both view
	if json.Unmarshal(get("", nil, 200), &both) != nil || len(both.Sources) != 2 || both.Active != before.Active {
		t.Fatal("adding switched source", both)
	}
	if hitsA.Load()+hitsB.Load() != 0 {
		t.Fatal("inventory contacted owned sources")
	}
	second := ""
	for _, s := range both.Sources {
		if s.ID != both.Active {
			second = s.ID
		}
	}
	payload := json.RawMessage(folderPayload)
	if r := owner.call(t, davFilesDownloadPath, payload); r.status != 200 || string(r.body) != "first source" {
		t.Fatal("did not select A", r.status, string(r.body))
	}
	hold.Store(true)
	finished := make(chan deviceHTTPSReply, 1)
	go func() { finished <- owner.call(t, davFilesDownloadPath, payload) }()
	select {
	case <-oldInFlight:
	case <-time.After(2 * time.Second):
		t.Fatal("no in-flight A response")
	}
	id = preview(map[string]any{"operation": "select", "sourceId": second})
	commit(id, true, 200)
	select {
	case r := <-finished:
		if r.status != 409 || !strings.Contains(string(r.body), "dav_source_changed") {
			t.Fatal("old response wrong fate", r.status, string(r.body))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("switch did not cancel old provider read")
	}
	if r := owner.call(t, davFilesDownloadPath, payload); r.status != 200 || string(r.body) != "second source" {
		t.Fatal("did not select B", r.status, string(r.body))
	}
	get("/preview", map[string]any{"operation": "forget", "sourceId": second}, 409)
	if hitsA.Load() != 2 || hitsB.Load() != 1 {
		t.Fatal("unexpected fallback or probe", hitsA.Load(), hitsB.Load())
	}
	reopened, err := core.OpenNativeDAVRegistry(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := reopened.Load(); err != nil || selected.Collection != b.URL+"/archive/" {
		t.Fatal("detached consumer lost selection", selected, err)
	}
}

func TestWebDAVNamedPeerFirstReviewAndDurableCatalogRetainPair(t *testing.T) {
	provider := httptest.NewTLSServer(http.NotFoundHandler())
	defer provider.Close()
	s, owner, anonymous := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	_, port, _ := net.SplitHostPort(s.host)
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	registry, e := core.OpenNativeDAVRegistry(dir, port)
	if e != nil || s.ConfigureDAVRegistry(registry) != nil {
		t.Fatal("open empty registry", e)
	}
	const collection = "https://nas.private.test:443/archives/"
	const ip = "192.168.12.36"
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}))
	draft := map[string]any{"collection": collection, "caPEM": ca, "privateLan": true, "privateIP": ip}
	if r := anonymous.call(t, davRegistryPreviewPath, draft); r.status != 403 {
		t.Fatal("anonymous can preview a pinned peer", r.status)
	}
	r := owner.call(t, davRegistryPreviewPath, draft)
	var plan davRegistryView
	if r.status != 200 || json.Unmarshal(r.body, &plan) != nil || plan.ID == "" || plan.PrivateIP != ip || plan.Collection != collection || plan.Configured {
		t.Fatal("preview did not bind the certificate name and private address", r.status, string(r.body))
	}
	draft["privateIP"] = "169.254.169.254"
	if r = owner.call(t, davRegistryPreviewPath, draft); r.status != 400 {
		t.Fatal("changed out-of-scope address had an approval", r.status)
	}
	r = owner.call(t, davRegistryCommitPath, map[string]any{"planId": plan.ID, "confirm": true})
	var saved davRegistryView
	if r.status != 200 || json.Unmarshal(r.body, &saved) != nil || !saved.Configured || saved.PrivateIP != ip || saved.Collection != collection {
		t.Fatal("confirmed source drifted", r.status, string(r.body))
	}
	second, e := core.OpenNativeDAVRegistry(dir, port)
	if e != nil {
		t.Fatal(e)
	}
	catalog, _, e := second.Catalog()
	remembered, ok := catalog.Source(catalog.Active)
	active := s.davFiles.Load()
	if e != nil || !ok || remembered.PrivateIP != ip || remembered.Collection != collection ||
		active == nil || active.privateIP != ip {
		t.Fatal("saved registration or live source lost the pin", e)
	}
}

func TestWebDAVHTTPSOwnerCanBindDownloadToListedVersion(t *testing.T) {
	const tag = `"q4-v1"`
	var mode atomic.Int32
	var reads atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PROPFIND" && r.URL.Path == "/owned/" {
			if !strings.Contains(string(mustReadDAVVersionRequest(t, r)), "getetag") {
				t.Error("versioned listing did not request getetag")
			}
			w.WriteHeader(207)
			fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/owned/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/owned/report.txt</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>"q4-v1"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/owned/report.txt" {
			t.Errorf("unexpected owned provider request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		reads.Add(1)
		if r.Header.Get("If-Match") != tag {
			t.Error("provider received unpinned request")
		}
		switch mode.Load() {
		case 1:
			w.WriteHeader(412)
		case 2:
			w.Header().Set("ETag", `"q4-v2"`)
		case 3:
			w.Header().Add("ETag", tag)
			w.Header().Add("ETag", tag)
		case 4:
		default:
			w.Header().Set("ETag", tag)
		}
		fmt.Fprint(w, "files-version-bytes")
	}))
	defer peer.Close()
	s, owner, _ := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	if err := s.ConfigureDAVFiles(peer.URL+"/owned/", peer.Certificate(), nil, false); err != nil {
		t.Fatal(err)
	}
	list := owner.callWithHeaders(t, davFilesListPath, nil, map[string]string{"X-Happy-DAV-Validators": "strong-etag"})
	var entries []davsource.Entry
	if list.status != 200 || json.Unmarshal(list.body, &entries) != nil || len(entries) != 1 || entries[0].ETag != tag {
		t.Fatalf("no listed version: %d %s", list.status, list.body)
	}
	for _, invalid := range []any{nil, "", "*", `W/"weak"`, "x"} {
		bad := owner.call(t, davFilesDownloadPath, map[string]any{"name": "report.txt", "ifMatch": invalid})
		if bad.status != 400 || reads.Load() != 0 {
			t.Fatalf("invalid validator reached provider: %q %d %d", invalid, bad.status, reads.Load())
		}
	}
	for i := int32(0); i < 5; i++ {
		mode.Store(i)
		result := owner.call(t, davFilesDownloadPath, map[string]any{"name": "report.txt", "ifMatch": entries[0].ETag})
		if i == 0 && (result.status != 200 || string(result.body) != "files-version-bytes") ||
			i != 0 && (result.status != 412 || strings.Contains(string(result.body), "files-version-bytes")) {
			t.Fatalf("case %d: %d %s", i, result.status, result.body)
		}
	}
	if reads.Load() != 5 {
		t.Fatalf("unexpected upstream calls: %d", reads.Load())
	}
}

func mustReadDAVVersionRequest(t *testing.T, r *http.Request) []byte {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
	}
	return body
}
