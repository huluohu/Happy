package webdavservice

import (
	"context"
	"encoding/xml"
	"errors"
	"golang.org/x/net/webdav"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ifReady(t *testing.T, c *http.Client, base string) (string, string) {
	t.Helper()
	token := createOwnedLease(t, c, base, "Second-60")
	status, body, h := req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	return token, h.Get("ETag")
}
func TestOwnedHTTPSIfANDClosedPredicatesAndLegacyLease(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	for _, condition := range []string{
		"(" + token + " [\"stale\"])", "(" + token + " [W/" + etag + "])",
		"(<" + uuidLockToken() + "> [" + etag + "])",
	} {
		status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": condition})
		want(t, status, 412, body)
	}
	for _, condition := range []string{
		"(Not " + token + " [" + etag + "])", "(" + token + " [" + etag + "]) (" + token + ")",
		"<" + base + "/dav/file> (" + token + " [" + etag + "])", "(" + token + " [" + etag + "] <urn:extra>)",
		"([" + etag + "])", "(" + token + " [not-quoted])", "(" + token + " [" + etag + "]) trailing",
	} {
		status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": condition})
		want(t, status, 400, body)
	}
	status, body, _ := req(t, c, base, "alice", "DELETE", "/dav/file", "", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 400, body)
	status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "original" || h.Get("ETag") != etag {
		t.Fatal("failed predicate changed representation", body, h)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "no-token", nil)
	want(t, status, 423, body)
	status, body, h = req(t, c, base, "alice", "PUT", "/dav/file", "after-order-one", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 204, body)
	etag = h.Get("ETag")
	status, body, h = req(t, c, base, "alice", "PUT", "/dav/file", "after-order-two", map[string]string{"If": "([" + etag + "] " + token + ")"})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "LOCK", "/dav/file", "", map[string]string{"If": "(" + token + ")", "Timeout": "Second-60"})
	want(t, status, 200, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
	want(t, status, 204, body)
}
func TestOwnedHTTPSIfANDWrongPathSubjectMissingAndExpiredToken(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/other", "other", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/other", leaseInfo, map[string]string{"Depth": "0", "Timeout": "Second-1"})
	want(t, status, 200, body)
	other := h.Get("Lock-Token")
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "(" + other + " [" + etag + "])"})
	want(t, status, 412, body)
	status, body, _ = req(t, c, base, "bob", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, _ = req(t, c, base, "bob", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 412, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/missing", "must-not-write", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 412, body)
	status, body, h = req(t, c, base, "alice", "HEAD", "/dav/other", "", nil)
	want(t, status, 200, body)
	time.Sleep(1200 * time.Millisecond)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/other", "must-not-write", map[string]string{"If": "(" + other + " [" + h.Get("ETag") + "])"})
	want(t, status, 412, body)
}
func TestOwnedHTTPSIfANDTwoConcurrentSameVersionWriters(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	headers := map[string]string{"If": "(" + token + " [" + etag + "])"}
	first := leaseAsync(c, base, "PUT", "/dav/file", "one", headers)
	second := leaseAsync(c, base, "PUT", "/dav/file", "two", headers)
	statuses := []int{}
	for _, result := range []<-chan leaseHTTPResult{first, second} {
		select {
		case r := <-result:
			if r.err != nil {
				t.Fatal(r.err)
			}
			statuses = append(statuses, r.status)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent conditional PUT stalled")
		}
	}
	sort.Ints(statuses)
	if statuses[0] != 204 || statuses[1] != 412 {
		t.Fatal("same old version committed more than once", statuses)
	}
	status, body, _ := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "one" && body != "two" {
		t.Fatal(body)
	}
}
func davETag(t *testing.T, body string) string {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(body))
	for {
		token, err := d.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatal(err)
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Space == "DAV:" && start.Name.Local == "getetag" {
			var value string
			if err := d.DecodeElement(&value, &start); err != nil {
				t.Fatal(err)
			}
			return value
		}
	}
	t.Fatal("no DAV:getetag", body)
	return ""
}
func TestOwnedHTTPSUnifiedStrongETagAndOffsets(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	for _, method := range []string{"GET", "HEAD"} {
		status, body, h := req(t, c, base, "alice", method, "/dav/file", "", nil)
		want(t, status, 200, body)
		if h.Get("ETag") != etag {
			t.Fatal(method, "validator differs")
		}
		if method == "GET" && body != "original" {
			t.Fatal("ETag consumed GET stream", body)
		}
	}
	propfind := "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop></D:propfind>"
	status, body, _ := req(t, c, base, "alice", "PROPFIND", "/dav/file", propfind, map[string]string{"Depth": "0"})
	want(t, status, 207, body)
	if davETag(t, body) != etag {
		t.Fatal("PROPFIND validator differs", body)
	}
	status, body, _ = req(t, c, base, "alice", "PROPFIND", "/dav/", propfind, map[string]string{"Depth": "1"})
	want(t, status, 207, body)
	if !strings.Contains(body, etag) {
		t.Fatal("Readdir ETag differs", body)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/unrelated", "unrelated", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	if h.Get("ETag") != etag {
		t.Fatal("unrelated snapshot changed validator")
	}
	status, body, h = req(t, c, base, "alice", "PUT", "/dav/file", "replacement", map[string]string{"If": "(" + token + " [" + etag + "])", "If-Match": etag})
	want(t, status, 204, body)
	next := h.Get("ETag")
	if next == etag || !strings.HasPrefix(next, "\"sha256-") {
		t.Fatal("bad PUT response validator", next)
	}
	status, body, h = req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "replacement" || h.Get("ETag") != next {
		t.Fatal("PUT vs GET validator mismatch", body, h)
	}
}
func TestOwnedHTTPSIfANDDeniedFinalAdmissionPreservesBytesAndLease(t *testing.T) {
	c, base, admission := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	admission.deny.Store(true)
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "not-published", map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 503, body)
	admission.deny.Store(false)
	status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "original" || h.Get("ETag") != etag {
		t.Fatal("denied transaction changed bytes", body, h)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "no-token", nil)
	want(t, status, 423, body)
}

type hashBarrier struct {
	hashContext      context.Context
	opens            atomic.Int32
	entered, release chan struct{}
}
type hashBarrierResources struct {
	Resources
	barrier *hashBarrier
}
type hashBarrierTx struct {
	Transaction
	barrier *hashBarrier
}
type hashBarrierFS struct {
	webdav.FileSystem
	barrier *hashBarrier
}
type hashBarrierFile struct {
	webdav.File
	barrier *hashBarrier
	paused  bool
}

func (r hashBarrierResources) Begin(c context.Context, s string, w bool) (Transaction, error) {
	tx, e := r.Resources.Begin(c, s, w)
	if e != nil {
		return nil, e
	}
	return hashBarrierTx{tx, r.barrier}, nil
}
func (tx hashBarrierTx) FileSystem() webdav.FileSystem {
	return hashBarrierFS{tx.Transaction.FileSystem(), tx.barrier}
}
func (f hashBarrierFS) OpenFile(c context.Context, n string, flag int, mode os.FileMode) (webdav.File, error) {
	file, e := f.FileSystem.OpenFile(c, n, flag, mode)
	if e != nil {
		return nil, e
	}
	if n == "/file" && flag == os.O_RDONLY && f.barrier.opens.Add(1) == 2 {
		f.barrier.hashContext = c
		return &hashBarrierFile{File: file, barrier: f.barrier}, nil
	}
	return file, nil
}
func (f *hashBarrierFile) Read(p []byte) (int, error) {
	n, e := f.File.Read(p)
	if n > 0 && !f.paused {
		f.paused = true
		close(f.barrier.entered)
		<-f.barrier.release
	}
	return n, e
}

type hashLiveAccess struct {
	testAccess
	ctx     context.Context
	revoked *atomic.Bool
}

func (a hashLiveAccess) Context() context.Context { return a.ctx }
func (a hashLiveAccess) Check() error {
	if a.revoked.Load() {
		return errors.New("synthetic authority revoked")
	}
	return a.ctx.Err()
}
func (a hashLiveAccess) AdmitMutation(f func() error) error {
	if e := a.Check(); e != nil {
		return e
	}
	return f()
}
func TestOwnedHTTPSPostWriteHashCancellationOrAuthorityLossDoesNotPublish(t *testing.T) {
	for _, cause := range []string{"client-cancel", "authority-context", "authority-check"} {
		t.Run(cause, func(t *testing.T) {
			svc, _, _, _ := fixture(t)
			server := httptest.NewTLSServer(svc)
			defer server.Close()
			c, base := server.Client(), server.URL
			token, etag := ifReady(t, c, base)
			grantCtx, revoke := context.WithCancel(context.Background())
			defer revoke()
			var revoked atomic.Bool
			originalAuthority := svc.cfg.Authority
			svc.cfg.Authority = func(r *http.Request) (Access, error) {
				user, pass, ok := r.BasicAuth()
				if ok && user == "revocable" && pass == "synthetic-owned-secret" {
					return hashLiveAccess{testAccess{"alice"}, grantCtx, &revoked}, nil
				}
				return originalAuthority(r)
			}
			barrier := &hashBarrier{entered: make(chan struct{}), release: make(chan struct{})}
			svc.cfg.Resources = hashBarrierResources{svc.cfg.Resources, barrier}
			t.Cleanup(func() {
				select {
				case <-barrier.release:
				default:
					close(barrier.release)
				}
			})
			clientCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, e := http.NewRequestWithContext(clientCtx, "PUT", base+"/dav/file", strings.NewReader(strings.Repeat("changed-", 9000)))
			if e != nil {
				t.Fatal(e)
			}
			r.SetBasicAuth("revocable", "synthetic-owned-secret")
			r.Header.Set("If", "("+token+" ["+etag+"])")
			done := make(chan leaseHTTPResult, 1)
			go func() {
				response, e := c.Do(r)
				if e != nil {
					done <- leaseHTTPResult{err: e}
					return
				}
				defer response.Body.Close()
				body, e := io.ReadAll(response.Body)
				done <- leaseHTTPResult{response.StatusCode, string(body), e}
			}()
			select {
			case <-barrier.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("post-write hash not reached")
			}
			if cause == "client-cancel" {
				cancel()
			} else if cause == "authority-context" {
				revoke()
			} else {
				revoked.Store(true)
			}
			if cause != "authority-check" {
				select {
				case <-barrier.hashContext.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("server did not observe cancellation")
				}
			}
			close(barrier.release)
			select {
			case result := <-done:
				if result.err == nil && result.status < 400 {
					t.Fatal("cancelled/revoked hash published", result)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancelled hash failed to drain")
			}
			status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
			want(t, status, 200, body)
			if body != "original" || h.Get("ETag") != etag {
				t.Fatal("hash failure published staged data", body, h)
			}
			status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
			want(t, status, 423, body)
		})
	}
}

type hashObservedResources struct {
	Resources
	bytes *atomic.Int64
}
type hashObservedTx struct {
	Transaction
	bytes *atomic.Int64
}
type hashObservedFS struct {
	webdav.FileSystem
	bytes *atomic.Int64
}
type hashObservedFile struct {
	webdav.File
	bytes *atomic.Int64
}

func (r hashObservedResources) Begin(c context.Context, s string, w bool) (Transaction, error) {
	tx, e := r.Resources.Begin(c, s, w)
	if e != nil {
		return nil, e
	}
	return hashObservedTx{tx, r.bytes}, nil
}
func (tx hashObservedTx) FileSystem() webdav.FileSystem {
	return hashObservedFS{tx.Transaction.FileSystem(), tx.bytes}
}
func (f hashObservedFS) OpenFile(c context.Context, n string, flag int, mode os.FileMode) (webdav.File, error) {
	file, e := f.FileSystem.OpenFile(c, n, flag, mode)
	if e != nil {
		return nil, e
	}
	return hashObservedFile{file, f.bytes}, nil
}
func (f hashObservedFile) Read(p []byte) (int, error) {
	n, e := f.File.Read(p)
	f.bytes.Add(int64(n))
	return n, e
}
func TestOwnedHTTPSPropfindHashBudgetBoundsRepeatedValidatorReads(t *testing.T) {
	svc, _, _, _ := fixture(t)
	server := httptest.NewTLSServer(svc)
	defer server.Close()
	c, base := server.Client(), server.URL
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", strings.Repeat("x", 1<<19), nil)
	want(t, status, 201, body)
	var observed atomic.Int64
	svc.cfg.Resources = hashObservedResources{svc.cfg.Resources, &observed}
	propfind := "<D:propfind xmlns:D=\"DAV:\"><D:prop>" + strings.Repeat("<D:getetag/>", 6) + "</D:prop></D:propfind>"
	status, body, _ = req(t, c, base, "alice", "PROPFIND", "/dav/file", propfind, map[string]string{"Depth": "0"})
	want(t, status, 500, body)
	if observed.Load() > svc.cfg.Resources.Limits().MaxTotalBytes || observed.Load() == 0 {
		t.Fatal("PROPFIND exceeded admitted aggregate hash budget", observed.Load())
	}
}
func TestOwnedHTTPSIfANDOpaqueTagSyntaxAndDuplicateFields(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	for _, opaque := range []string{"\"x]([)\"", "\"a,b\"", "\"a\\b\"", "\"\""} {
		status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "(" + token + " [" + opaque + "])"})
		want(t, status, 412, body)
	}
	r, e := http.NewRequest("PUT", base+"/dav/file", strings.NewReader("must-not-write"))
	if e != nil {
		t.Fatal(e)
	}
	r.SetBasicAuth("alice", "synthetic-owned-secret")
	r.Header.Add("If", "("+token+" ["+etag+"])")
	r.Header.Add("If", "("+token+")")
	response, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	body, e := io.ReadAll(response.Body)
	if e != nil {
		t.Fatal(e)
	}
	want(t, response.StatusCode, 400, string(body))
	status, text, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "(" + token + strings.Repeat(" ", 4096) + " [" + etag + "])"})
	want(t, status, 400, text)
}

func (f hashObservedFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	if d, ok := f.File.(webdav.DeadPropsHolder); ok {
		return d.DeadProps()
	}
	return nil, webdav.ErrNotImplemented
}
func (f hashObservedFile) Patch(p []webdav.Proppatch) ([]webdav.Propstat, error) {
	if d, ok := f.File.(webdav.DeadPropsHolder); ok {
		return d.Patch(p)
	}
	return nil, webdav.ErrNotImplemented
}
func TestOwnedHTTPSIfANDQuotaFailurePreservesOriginalVersionAndLease(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", strings.Repeat("x", 1<<20+1), map[string]string{"If": "(" + token + " [" + etag + "])"})
	want(t, status, 507, body)
	status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "original" || h.Get("ETag") != etag {
		t.Fatal("quota failure published new version", body, h)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
	want(t, status, 423, body)
}

func TestOwnedHTTPSIfANDStillHonorsWeakHTTPIfNoneMatch(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token, etag := ifReady(t, c, base)
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", map[string]string{"If": "(" + token + " [" + etag + "])", "If-None-Match": "W/" + etag})
	want(t, status, 412, body)
	status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "original" || h.Get("ETag") != etag {
		t.Fatal("HTTP precondition bypassed by valid AND", body, h)
	}
}

func TestOwnedHTTPSConditionalDeleteRejectsStaleFileAndChecksCollectionExistence(t *testing.T) {
	t.Chdir(t.TempDir())
	c, base, _ := ownedLeaseTLS(t)
	check := func(method, path, body string, headers map[string]string, code int) http.Header {
		t.Helper()
		status, response, got := req(t, c, base, "alice", method, path, body, headers)
		want(t, status, code, response)
		return got
	}
	check("MKCOL", "/dav/keep", "", nil, 201)
	check("PUT", "/dav/keep/data", "old", nil, 201)
	old := check("HEAD", "/dav/keep/data", "", nil, 200).Get("ETag")
	check("PUT", "/dav/keep/data", "new", map[string]string{"If-Match": old}, 204)
	current := check("HEAD", "/dav/keep/data", "", nil, 200).Get("ETag")
	if old == "" || current == "" || old == current {
		t.Fatal("fixture did not establish distinct strong validators")
	}
	check("DELETE", "/dav/keep/data", "", map[string]string{"If-Match": old}, 412)
	check("DELETE", "/dav/keep", "", map[string]string{"If-None-Match": "*"}, 412)
	check("DELETE", "/dav/keep", "", map[string]string{"If-Match": current}, 412)
	status, response, headers := req(t, c, base, "alice", "GET", "/dav/keep/data", "", nil)
	want(t, status, 200, response)
	if response != "new" || headers.Get("ETag") != current {
		t.Fatal("refused writes changed the committed file", response, headers.Get("ETag"))
	}
	check("DELETE", "/dav/keep/data", "", map[string]string{"If-Match": current}, 204)
	check("DELETE", "/dav/keep/data", "", map[string]string{"If-Match": "*"}, 412)
	check("DELETE", "/dav/keep", "", map[string]string{"If-Match": "*"}, 204)
}
