package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/core"
)

func TestDAVFolderZIPHTTPS(t *testing.T) {
	const route = "/api/files/dav-source/snapshot"
	const content = "\x00审计\xff"
	var listings, reads atomic.Int32
	var changed atomic.Bool
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PROPFIND" && r.URL.Path == "/owned/Q4/" {
			n := listings.Add(1)
			tag := "v1"
			if changed.Load() && n%2 == 0 {
				tag = "v2"
			}
			root := r.URL.EscapedPath()
			w.WriteHeader(207)
			fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>%s%%E5%%AE%%A1%%E8%%AE%%A1%%20Q4.bin</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>"%s"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>%snested/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, root, root, tag, root)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/owned/Q4/审计 Q4.bin" && r.Header.Get("If-Match") == `"v1"` {
			reads.Add(1)
			w.Header().Set("ETag", `"v1"`)
			fmt.Fprint(w, content)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(404)
	}))
	defer peer.Close()
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	_, port, _ := net.SplitHostPort(s.host)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	registry, err := core.OpenNativeDAVRegistry(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := registry.Prepare(peer.URL+"/owned/", peer.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = registry.Publish(entry); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureDAVRegistry(registry); err != nil {
		t.Fatal(err)
	}
	cat, _, err := registry.Catalog()
	if err != nil || cat.Active == "" {
		t.Fatalf("catalog: %v, %v", cat, err)
	}
	body := map[string]any{"folder": []string{"Q4"}}
	headers := map[string]string{"X-Happy-DAV-Source": cat.Active}
	if r := anon.callWithHeaders(t, route, body, headers); r.status != 403 {
		t.Fatalf("anonymous: %d", r.status)
	}
	if r := owner.call(t, route, body); r.status != 409 {
		t.Fatalf("unstamped: %d", r.status)
	}
	if listings.Load()+reads.Load() != 0 {
		t.Fatal("unbound export contacted upstream")
	}
	r := owner.callWithHeaders(t, route, body, headers)
	if r.status != 200 {
		t.Fatalf("export: %d %s", r.status, r.body)
	}
	z, err := zip.NewReader(bytes.NewReader(r.body), int64(len(r.body)))
	if err != nil || len(z.File) != 2 {
		t.Fatalf("ZIP: %v", err)
	}
	var manifest struct {
		Skipped int    `json:"skippedDirectories"`
		Source  string `json:"sourceId"`
		Files   []struct {
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	f, err := z.Open("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(f).Decode(&manifest)
	f.Close()
	if err != nil || manifest.Source != cat.Active || manifest.Skipped != 1 || len(manifest.Files) != 1 || manifest.Files[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(content))) {
		t.Fatalf("manifest: %+v %v", manifest, err)
	}
	f, err = z.Open("files/审计 Q4.bin")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(raw) != content {
		t.Fatal("wrong archived bytes", err)
	}
	changed.Store(true)
	r = owner.callWithHeaders(t, route, body, headers)
	if r.status != 412 || strings.HasPrefix(string(r.body), "PK") || listings.Load() != 4 || reads.Load() != 2 {
		t.Fatalf("partial or drifted archive: %d", r.status)
	}
}
