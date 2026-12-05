package webdavservice

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"
)

// Design-stage RED probes only: no production implementation is present in
// this branch. The service, private files and HTTPS requests are real; all
// subjects and credentials belong to this fixture.
func TestOwnedHTTPSIfTokenAndETagAllowsExactCurrentVersion(t *testing.T) {
	svc, _, _, _ := fixture(t)
	server := httptest.NewTLSServer(svc)
	defer server.Close()
	c, base := server.Client(), server.URL
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/file", leaseInfo, map[string]string{"Depth": "0"})
	want(t, status, 200, body)
	token := h.Get("Lock-Token")
	status, body, h = req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	etag := h.Get("ETag")
	if etag == "" {
		t.Fatal("missing server-issued ETag")
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "new representation", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "new representation" {
		t.Fatal(body)
	}
}
func TestOwnedHTTPSIfTokenAndETagRejectsStaleVersionAsFalse(t *testing.T) {
	svc, _, _, _ := fixture(t)
	server := httptest.NewTLSServer(svc)
	defer server.Close()
	c, base := server.Client(), server.URL
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/file", leaseInfo, map[string]string{"Depth": "0"})
	want(t, status, 200, body)
	token := h.Get("Lock-Token")
	status, body, h = req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	old := h.Get("ETag")
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "already changed representation", map[string]string{"If": "(" + token + ")"})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "([" + old + "] " + token + ")"})
	want(t, status, 412, body)
	status, body, _ = req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "already changed representation" {
		t.Fatal("false AND wrote bytes", body)
	}
}
func TestOwnedHTTPSETagDistinguishesSameSizeSameMtimeContent(t *testing.T) {
	svc, _, _, _ := fixture(t)
	server := httptest.NewTLSServer(svc)
	defer server.Close()
	c, base := server.Client(), server.URL
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "AAAA", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	before := h.Get("ETag")
	resources := svc.cfg.Resources.(*PrivateResources)
	tx, err := resources.Begin(context.Background(), "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	original, err := tx.FileSystem().Stat(context.Background(), "/file")
	tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "BBBB", nil)
	want(t, status, 204, body)
	tx, err = resources.Begin(context.Background(), "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	// Only this owned native fixture's timestamp is set to model equal-mtime
	// filesystem observations. No production OS setting or arbitrary path is used.
	native := tx.(*privateTx)
	err = native.root.Chtimes("file", original.ModTime(), original.ModTime())
	info, statErr := native.root.Stat("file")
	tx.Rollback()
	if err != nil || statErr != nil {
		t.Fatal(err, statErr)
	}
	if info.Size() != original.Size() || !info.ModTime().Equal(original.ModTime()) || !info.Mode().IsRegular() {
		t.Fatal("collision fixture not established", info)
	}
	if info.Mode().Perm() != os.FileMode(0600) {
		t.Fatal("private custody changed")
	}
	status, body, h = req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	if h.Get("ETag") == before {
		t.Fatal("different bytes with identical size/mtime retained same advertised strong ETag")
	}
}
