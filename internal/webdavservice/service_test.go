package webdavservice

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/net/webdav"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testAccess struct{ subject string }

func (a testAccess) ServiceID() string                  { return "dav-test" }
func (a testAccess) SubjectID() string                  { return a.subject }
func (a testAccess) Context() context.Context           { return context.Background() }
func (a testAccess) Check() error                       { return nil }
func (a testAccess) AdmitMutation(f func() error) error { return f() }
func (a testAccess) Close()                             {}
func fixture(t *testing.T) (*Service, *http.Client, string, *os.Root) {
	t.Helper()
	directory, e := os.MkdirTemp(".", "webdav-owned-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	p, e := os.OpenRoot(directory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	resources, e := CreatePrivate(p, "dav-test", Limits{MaxFileBytes: 1024 * 1024, MaxTotalBytes: 2 * 1024 * 1024, MaxEntries: 64})
	if e != nil {
		t.Fatal(e)
	}
	svc, e := New(Config{AllowLoopbackHTTP: true, Prefix: "/dav", ServiceID: "dav-test", Resources: resources, Authority: func(r *http.Request) (Access, error) {
		user, pass, ok := r.BasicAuth()
		if !ok || pass != "synthetic-owned-secret" || (user != "alice" && user != "bob") {
			return nil, errors.New("denied")
		}
		return testAccess{user}, nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(svc)
	t.Cleanup(server.Close)
	t.Cleanup(func() { svc.Close(context.Background()); resources.Close() })
	return svc, server.Client(), server.URL, p
}
func req(t *testing.T, c *http.Client, base, user, method, name, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	r, e := http.NewRequest(method, base+name, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if user != "" {
		r.SetBasicAuth(user, "synthetic-owned-secret")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	res, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, string(b), res.Header
}
func want(t *testing.T, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d want %d: %s", got, want, body)
	}
}
func TestOwnedLoopbackProtocolAndIsolation(t *testing.T) {
	_, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "", "OPTIONS", "/dav/", "", nil)
	want(t, s, 401, body)
	s, body, _ = req(t, c, b, "alice", "OPTIONS", "/dav/", "", nil)
	want(t, s, 200, body)
	s, body, _ = req(t, c, b, "alice", "MKCOL", "/dav/docs", "", nil)
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/docs/a", "hello", nil)
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/docs/a", "", nil)
	want(t, s, 200, body)
	if body != "hello" {
		t.Fatal(body)
	}
	s, body, h := req(t, c, b, "alice", "HEAD", "/dav/docs/a", "", nil)
	want(t, s, 200, body)
	if body != "" || h.Get("Content-Length") != "5" {
		t.Fatal(body, h)
	}
	s, body, _ = req(t, c, b, "bob", "GET", "/dav/docs/a", "", nil)
	want(t, s, 404, body)
	s, body, _ = req(t, c, b, "alice", "PROPFIND", "/dav/docs", "", map[string]string{"Depth": "1"})
	want(t, s, 207, body)
	if !strings.Contains(body, "/dav/docs/a") {
		t.Fatal(body)
	}
	s, body, _ = req(t, c, b, "alice", "COPY", "/dav/docs/a", "", map[string]string{"Destination": b + "/dav/docs/b"})
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "MOVE", "/dav/docs/b", "", map[string]string{"Destination": b + "/dav/docs/c"})
	want(t, s, 201, body)
	patch := `<d:propertyupdate xmlns:d="DAV:" xmlns:x="urn:test"><d:set><d:prop><x:color>green</x:color></d:prop></d:set></d:propertyupdate>`
	s, body, _ = req(t, c, b, "alice", "PROPPATCH", "/dav/docs/c", patch, nil)
	want(t, s, 207, body)
	if !strings.Contains(body, "200 OK") {
		t.Fatal(body)
	}
	s, body, _ = req(t, c, b, "alice", "PROPFIND", "/dav/docs/c", `<d:propfind xmlns:d="DAV:" xmlns:x="urn:test"><d:prop><x:color/></d:prop></d:propfind>`, map[string]string{"Depth": "0"})
	want(t, s, 207, body)
	if !strings.Contains(body, "green") {
		t.Fatal(body)
	}
	lock := `<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockinfo>`
	s, body, h = req(t, c, b, "alice", "LOCK", "/dav/docs/c", lock, map[string]string{"Timeout": "Second-60"})
	want(t, s, 200, body)
	token := h.Get("Lock-Token")
	if token == "" {
		t.Fatal("no token")
	}
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/docs/c", "blocked", nil)
	want(t, s, 423, body)
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/docs/c", "allowed", map[string]string{"If": "(" + token + ")"})
	want(t, s, 204, body)
	s, body, _ = req(t, c, b, "alice", "UNLOCK", "/dav/docs/c", "", map[string]string{"Lock-Token": token})
	want(t, s, 204, body)
	s, body, _ = req(t, c, b, "alice", "DELETE", "/dav/docs/c", "", nil)
	want(t, s, 204, body)
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/docs/c", "", nil)
	want(t, s, 404, body)
}

func TestBoundariesRollbackAndPreconditions(t *testing.T) {
	_, c, b, _ := fixture(t)
	s, body, h := req(t, c, b, "alice", "PUT", "/dav/a", "original", nil)
	want(t, s, 201, body)
	etag := h.Get("ETag")
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/a", "must-not-write", map[string]string{"If-Match": `"wrong"`})
	want(t, s, 412, body)
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/a", "must-not-write", map[string]string{"If-None-Match": "*"})
	want(t, s, 412, body)
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/a", strings.Repeat("x", 1024*1024+1), nil)
	if s < 400 {
		t.Fatalf("oversize accepted %d", s)
	}
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if body != "original" {
		t.Fatal("failed PUT changed original:", len(body))
	}
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/a", "updated", map[string]string{"If-Match": etag})
	want(t, s, 204, body)
	for _, p := range []string{"/dav/../escape", "/dav/%2e%2e/escape", "/dav/a%2fb", "/dav/a%5cb", "/dav//a", "/davish/a"} {
		s, body, _ = req(t, c, b, "alice", "PUT", p, "bad", nil)
		if s < 400 {
			t.Fatalf("path accepted: %q %d %s", p, s, body)
		}
	}
	s, body, _ = req(t, c, b, "alice", "MKCOL", "/dav/dir", "", nil)
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "COPY", "/dav/dir", "", map[string]string{"Destination": b + "/dav/dir/child"})
	want(t, s, 403, body)
	s, body, _ = req(t, c, b, "alice", "COPY", "/dav/a", "", map[string]string{"Destination": "http://outside.invalid/dav/b"})
	want(t, s, 400, body)
	s, body, _ = req(t, c, b, "alice", "DELETE", "/dav/", "", nil)
	want(t, s, 403, body)
}
func TestCollectionPropertiesCopyAndMove(t *testing.T) {
	_, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "MKCOL", "/dav/dir", "", nil)
	want(t, s, 201, body)
	patch := `<d:propertyupdate xmlns:d="DAV:" xmlns:x="urn:test"><d:set><d:prop><x:color>green</x:color></d:prop></d:set></d:propertyupdate>`
	s, body, _ = req(t, c, b, "alice", "PROPPATCH", "/dav/dir", patch, nil)
	want(t, s, 207, body)
	s, body, _ = req(t, c, b, "alice", "COPY", "/dav/dir", "", map[string]string{"Destination": b + "/dav/copy"})
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "PROPFIND", "/dav/copy", `<d:propfind xmlns:d="DAV:" xmlns:x="urn:test"><d:prop><x:color/></d:prop></d:propfind>`, map[string]string{"Depth": "0"})
	want(t, s, 207, body)
	if !strings.Contains(body, "green") {
		t.Fatal("collection COPY lost dead property:", body)
	}
}
func TestConcurrentPUTIsWholeVersion(t *testing.T) {
	_, c, b, _ := fixture(t)
	var wg sync.WaitGroup
	fail := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payload := strings.Repeat(string(rune('a'+i)), 64*1024)
			r, _ := http.NewRequest("PUT", b+"/dav/a", strings.NewReader(payload))
			r.SetBasicAuth("alice", "synthetic-owned-secret")
			res, e := c.Do(r)
			if e != nil {
				fail <- e
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != 201 && res.StatusCode != 204 {
				fail <- fmt.Errorf("PUT %d", res.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	close(fail)
	for e := range fail {
		t.Error(e)
	}
	s, body, _ := req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if len(body) != 64*1024 || strings.Trim(body, string(body[0])) != "" {
		t.Fatal("mixed version")
	}
}

func TestMoveDefaultOverwriteAndInvalidOverwrite(t *testing.T) {
	_, c, b, _ := fixture(t)
	for _, p := range []string{"a", "b"} {
		s, body, _ := req(t, c, b, "alice", "PUT", "/dav/"+p, p, nil)
		want(t, s, 201, body)
	}
	s, body, _ := req(t, c, b, "alice", "COPY", "/dav/a", "", map[string]string{"Destination": b + "/dav/c", "Overwrite": "invalid"})
	want(t, s, 400, body)
	s, body, _ = req(t, c, b, "alice", "MOVE", "/dav/a", "", map[string]string{"Destination": b + "/dav/b"})
	want(t, s, 204, body)
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/b", "", nil)
	want(t, s, 200, body)
	if body != "a" {
		t.Fatal(body)
	}
}
func TestPrivateReopenAndRejectSymlink(t *testing.T) {
	svc, c, b, parent := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "retained", nil)
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "PROPPATCH", "/dav/a", `<d:propertyupdate xmlns:d="DAV:" xmlns:x="urn:test"><d:set><d:prop><x:color>green</x:color></d:prop></d:set></d:propertyupdate>`, nil)
	want(t, s, 207, body)
	if e := svc.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	old := svc.cfg.Resources.(*PrivateResources)
	if e := old.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenPrivate(parent, "dav-test")
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	tx, e := reopened.Begin(context.Background(), "alice", false)
	if e != nil {
		t.Fatal(e)
	}
	f, e := tx.FileSystem().OpenFile(context.Background(), "/a", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	content, _ := io.ReadAll(f)
	props, e := f.(webdav.DeadPropsHolder).DeadProps()
	f.Close()
	tx.Rollback()
	if string(content) != "retained" || e != nil || len(props) != 1 {
		t.Fatal(string(content), props, e)
	}
	var gen string
	for _, v := range reopened.manifest.Scopes {
		gen = v
	}
	if e := reopened.root.Symlink("a", gen+"/data/link"); e != nil {
		t.Fatal(e)
	}
	if tx, e := reopened.Begin(context.Background(), "alice", false); e == nil {
		tx.Rollback()
		t.Fatal("symlink admitted")
	}
}
func TestInterruptedRealHTTPUploadRollsBack(t *testing.T) {
	_, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "original", nil)
	want(t, s, 201, body)
	u, _ := url.Parse(b)
	conn, e := net.Dial("tcp", u.Host)
	if e != nil {
		t.Fatal(e)
	}
	_, e = fmt.Fprintf(conn, "PUT /dav/a HTTP/1.1\r\nHost: %s\r\nAuthorization: Basic %s\r\nContent-Length: 100000\r\n\r\npartial", u.Host, base64.StdEncoding.EncodeToString([]byte("alice:synthetic-owned-secret")))
	if e != nil {
		t.Fatal(e)
	}
	conn.Close()
	// The following read waits on the same provider's cancellation-aware gate.
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if body != "original" {
		t.Fatal("interrupted PUT published", body)
	}
}

func TestPlainHTTPRequiresExplicitOwnedLoopback(t *testing.T) {
	svc, c, b, _ := fixture(t)
	svc.cfg.AllowLoopbackHTTP = false
	s, body, _ := req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 426, body)
	svc.cfg.AllowLoopbackHTTP = true
	r := httptest.NewRequest("GET", "http://example.invalid/dav/a", nil)
	r.RemoteAddr = "192.0.2.1:12345"
	r.SetBasicAuth("alice", "synthetic-owned-secret")
	w := httptest.NewRecorder()
	svc.ServeHTTP(w, r)
	want(t, w.Code, 426, w.Body.String())
}

type revocableAccess struct {
	testAccess
	ctx     context.Context
	mu      sync.Mutex
	checks  atomic.Int32
	entered chan struct{}
}

func (a *revocableAccess) Context() context.Context { return a.ctx }
func (a *revocableAccess) Check() error {
	if a.checks.Add(1) == 4 {
		close(a.entered)
	}
	return a.ctx.Err()
}
func (a *revocableAccess) AdmitMutation(f func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.ctx.Err(); e != nil {
		return e
	}
	return f()
}
func TestRevocationInterruptsStalledNetworkBody(t *testing.T) {
	svc, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "original", nil)
	want(t, s, 201, body)
	grantCtx, revoke := context.WithCancel(context.Background())
	defer revoke()
	grant := &revocableAccess{testAccess: testAccess{"alice"}, ctx: grantCtx, entered: make(chan struct{})}
	authority := svc.cfg.Authority
	svc.cfg.Authority = func(r *http.Request) (Access, error) {
		if user, _, _ := r.BasicAuth(); user == "revocable" {
			return grant, nil
		}
		return authority(r)
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	clientCtx, clientCancel := context.WithCancel(context.Background())
	defer clientCancel()
	r, _ := http.NewRequestWithContext(clientCtx, "PUT", b+"/dav/a", pr)
	r.SetBasicAuth("revocable", "synthetic-owned-secret")
	result := make(chan error, 1)
	go func() {
		res, e := c.Do(r)
		if e == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode < 400 {
				e = fmt.Errorf("revoked upload accepted %d", res.StatusCode)
			}
		}
		result <- e
	}()
	if _, e := pw.Write([]byte("partial")); e != nil {
		t.Fatal(e)
	}
	select {
	case <-grant.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("upload never entered real resource I/O")
	}
	revoke()
	// Do not close the client request body until the server's provider gate has
	// drained. Otherwise the client disconnect, not revocation, proves the test.
	txResult := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		tx, e := svc.cfg.Resources.Begin(ctx, "alice", false)
		if e == nil {
			tx.Rollback()
		}
		txResult <- e
	}()
	if e := <-txResult; e != nil {
		t.Fatal("revocation did not interrupt body:", e)
	}
	clientCancel()
	pw.Close()
	<-result
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if body != "original" {
		t.Fatal("revoked upload published", body)
	}
}

func TestRootPropertiesSurviveReopen(t *testing.T) {
	svc, c, b, parent := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PROPPATCH", "/dav/", `<d:propertyupdate xmlns:d="DAV:" xmlns:x="urn:test"><d:set><d:prop><x:color>green</x:color></d:prop></d:set></d:propertyupdate>`, nil)
	want(t, s, 207, body)
	svc.Close(context.Background())
	svc.cfg.Resources.(*PrivateResources).Close()
	r, e := OpenPrivate(parent, "dav-test")
	if e != nil {
		t.Fatal("valid root property not reopenable:", e)
	}
	r.Close()
}
func TestQuotaFailureIsAtomicAcrossCopyAndSubjects(t *testing.T) {
	_, c, b, _ := fixture(t)
	for _, p := range []string{"a", "b"} {
		s, body, _ := req(t, c, b, "alice", "PUT", "/dav/"+p, strings.Repeat(p, 1024*1024), nil)
		want(t, s, 201, body)
	}
	s, body, _ := req(t, c, b, "bob", "PUT", "/dav/blocked", "x", nil)
	if s < 400 {
		t.Fatalf("global quota bypassed %d", s)
	}
	s, body, _ = req(t, c, b, "alice", "COPY", "/dav/a", "", map[string]string{"Destination": b + "/dav/c"})
	if s < 400 {
		t.Fatalf("COPY quota bypassed %d", s)
	}
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/c", "", nil)
	want(t, s, 404, body)
	s, body, _ = req(t, c, b, "alice", "DELETE", "/dav/b", "", nil)
	want(t, s, 204, body)
	s, body, _ = req(t, c, b, "bob", "PUT", "/dav/allowed", "x", nil)
	want(t, s, 201, body)
}

func TestLockConditionsCannotBypassAndDescendantLocksProtectDelete(t *testing.T) {
	_, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "MKCOL", "/dav/dir", "", nil)
	want(t, s, 201, body)
	s, body, _ = req(t, c, b, "alice", "PUT", "/dav/dir/a", "safe", nil)
	want(t, s, 201, body)
	lock := `<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockinfo>`
	s, body, h := req(t, c, b, "alice", "LOCK", "/dav/dir/a", lock, nil)
	want(t, s, 200, body)
	token := h.Get("Lock-Token")
	for _, condition := range []string{"(Not " + token + ")", "(" + token + " <urn:invalid>)", b + "/dav/other (" + token + ")", "<" + b + "/dav/other> (" + token + ")"} {
		s, body, _ = req(t, c, b, "alice", "PUT", "/dav/dir/a", "must-not-write", map[string]string{"If": condition})
		if s < 400 {
			t.Fatalf("unsafe lock condition accepted %q: %d %s", condition, s, body)
		}
	}
	s, body, _ = req(t, c, b, "alice", "DELETE", "/dav/dir", "", nil)
	want(t, s, 423, body)
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/dir/a", "", nil)
	want(t, s, 200, body)
	if body != "safe" {
		t.Fatal(body)
	}
}

func TestTransferBudgetInterruptsStalledBody(t *testing.T) {
	svc, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "original", nil)
	want(t, s, 201, body)
	svc.cfg.RequestTimeout = 100 * time.Millisecond
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	clientCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, _ := http.NewRequestWithContext(clientCtx, "PUT", b+"/dav/a", pr)
	r.SetBasicAuth("alice", "synthetic-owned-secret")
	result := make(chan struct{})
	go func() {
		res, e := c.Do(r)
		if e == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		close(result)
	}()
	if _, e := pw.Write([]byte("partial")); e != nil {
		t.Fatal(e)
	}
	// This access signal is independent of client cancellation; a time budget
	// must free the real provider even while its uploader continues to wait.
	deadline := time.NewTimer(250 * time.Millisecond)
	defer deadline.Stop()
	<-deadline.C
	txCtx, txCancel := context.WithTimeout(context.Background(), time.Second)
	defer txCancel()
	tx, e := svc.cfg.Resources.Begin(txCtx, "alice", false)
	if e != nil {
		t.Fatal("request timeout did not free resource:", e)
	}
	tx.Rollback()
	cancel()
	pw.Close()
	<-result
	svc.cfg.RequestTimeout = time.Second
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if body != "original" {
		t.Fatal(body)
	}
}

func TestCommittedSnapshotCannotBeMutatedInPlace(t *testing.T) {
	svc, _, _, _ := fixture(t)
	tx, e := svc.cfg.Resources.Begin(context.Background(), "alice", true)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	f, e := tx.FileSystem().OpenFile(context.Background(), "/a", os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		t.Fatal(e)
	}
	f.Write([]byte("committed"))
	f.Close()
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	f, e = tx.FileSystem().OpenFile(context.Background(), "/a", os.O_RDWR|os.O_TRUNC, 0600)
	if e == nil {
		f.Close()
		t.Fatal("published generation still writable")
	}
	if e = tx.Commit(); e == nil {
		t.Fatal("commit was not one-shot")
	}
}

func TestPreparedTransactionIsImmutableBeforeAdmission(t *testing.T) {
	svc, _, _, _ := fixture(t)
	tx, e := svc.cfg.Resources.Begin(context.Background(), "alice", true)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	f, e := tx.FileSystem().OpenFile(context.Background(), "/a", os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		t.Fatal(e)
	}
	f.Write([]byte("prepared"))
	f.Close()
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	f, e = tx.FileSystem().OpenFile(context.Background(), "/a", os.O_RDWR|os.O_TRUNC, 0600)
	if e == nil {
		f.Close()
		t.Fatal("prepared snapshot still mutable")
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

func TestTLSRangeAndFailClosedAuthority(t *testing.T) {
	svc, _, _, _ := fixture(t)
	svc.cfg.AllowLoopbackHTTP = false
	server := httptest.NewTLSServer(svc)
	defer server.Close()
	c := server.Client()
	b := server.URL
	s, body, h := req(t, c, b, "alice", "PUT", "/dav/a", "0123456789", nil)
	want(t, s, 201, body)
	if h.Get("ETag") == "" {
		t.Fatal("missing ETag")
	}
	s, body, h = req(t, c, b, "alice", "GET", "/dav/a", "", map[string]string{"Range": "bytes=2-5"})
	want(t, s, 206, body)
	if body != "2345" || h.Get("Content-Range") != "bytes 2-5/10" {
		t.Fatal(body, h)
	}
	s, body, h = req(t, c, b, "alice", "OPTIONS", "/dav/a", "", nil)
	want(t, s, 200, body)
	if strings.Contains(h.Get("Allow"), "POST") {
		t.Fatal("advertised unsupported POST")
	}
	svc.cfg.Authority = func(*http.Request) (Access, error) { return nil, nil }
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 401, body)
}

type deniedAdmissionAccess struct {
	testAccess
	attempts *atomic.Int32
}

func (a deniedAdmissionAccess) AdmitMutation(func() error) error {
	a.attempts.Add(1)
	return os.ErrPermission
}
func TestDeniedFinalAdmissionNeverPublishes(t *testing.T) {
	svc, c, b, _ := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "original", nil)
	want(t, s, 201, body)
	authority := svc.cfg.Authority
	var attempts atomic.Int32
	svc.cfg.Authority = func(r *http.Request) (Access, error) {
		if user, _, _ := r.BasicAuth(); user == "denied-at-commit" {
			return deniedAdmissionAccess{testAccess{"alice"}, &attempts}, nil
		}
		return authority(r)
	}
	s, body, _ = req(t, c, b, "denied-at-commit", "PUT", "/dav/a", "must-not-publish", nil)
	want(t, s, 503, body)
	if attempts.Load() != 1 {
		t.Fatal("missing final admission")
	}
	s, body, _ = req(t, c, b, "alice", "GET", "/dav/a", "", nil)
	want(t, s, 200, body)
	if body != "original" {
		t.Fatal("denied final commit published", body)
	}
}

func TestResourceServiceIdentityStableDuringPublication(t *testing.T) {
	svc, c, b, _ := fixture(t)
	resources := svc.cfg.Resources
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				if resources.ServiceID() != "dav-test" {
					panic("resource identity changed")
				}
			}
		}
	}()
	for i := 0; i < 3; i++ {
		s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "version", nil)
		if s != 201 && s != 204 {
			t.Fatal(s, body)
		}
	}
	close(done)
	wg.Wait()
}
