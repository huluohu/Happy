package webdavservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The entire protocol/filesystem/HTTPS path is real. Only the final live
// authority-admission decision is controlled to prove publication ordering.
type leasePause struct{ entered, release chan struct{} }
type leaseAdmission struct {
	deny        atomic.Bool
	failPrepare atomic.Bool
	failCommit  atomic.Bool
	pause       atomic.Pointer[leasePause]
}
type leaseFaultResources struct {
	Resources
	admission *leaseAdmission
}
type leaseFaultTx struct {
	Transaction
	admission *leaseAdmission
}

func (r leaseFaultResources) Begin(c context.Context, subject string, write bool) (Transaction, error) {
	tx, err := r.Resources.Begin(c, subject, write)
	if err != nil {
		return nil, err
	}
	return leaseFaultTx{tx, r.admission}, nil
}
func (tx leaseFaultTx) Prepare() error {
	if tx.admission.failPrepare.Load() {
		return errors.New("synthetic preparation failure")
	}
	return tx.Transaction.Prepare()
}
func (tx leaseFaultTx) Commit() error {
	if tx.admission.failCommit.Load() {
		return errors.New("synthetic commit callback failure")
	}
	return tx.Transaction.Commit()
}

type leaseAccess struct {
	testAccess
	admission *leaseAdmission
}

func (a leaseAccess) AdmitMutation(f func() error) error {
	if pause := a.admission.pause.Swap(nil); pause != nil {
		close(pause.entered)
		<-pause.release
	}
	if a.admission.deny.Load() {
		return errors.New("synthetic final authority revoked")
	}
	return f()
}
func ownedLeaseTLS(t *testing.T) (*http.Client, string, *leaseAdmission) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "webdav-lease-owned-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	resources, err := CreatePrivate(root, "dav-test", Limits{MaxFileBytes: 1 << 20, MaxTotalBytes: 2 << 20, MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	admission := &leaseAdmission{}
	svc, err := New(Config{Prefix: "/dav", ServiceID: "dav-test", Resources: leaseFaultResources{resources, admission}, Authority: func(r *http.Request) (Access, error) {
		user, pass, ok := r.BasicAuth()
		if !ok || pass != "synthetic-owned-secret" || (user != "alice" && user != "bob") {
			return nil, errors.New("denied")
		}
		return leaseAccess{testAccess{user}, admission}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(svc)
	t.Cleanup(func() { server.Close(); svc.Close(context.Background()); resources.Close() })
	return server.Client(), server.URL, admission
}

const leaseInfo = `<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockinfo>`

func createOwnedLease(t *testing.T, c *http.Client, base, timeout string) string {
	t.Helper()
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/file", leaseInfo, map[string]string{"Depth": "0", "Timeout": timeout})
	want(t, status, 200, body)
	token := h.Get("Lock-Token")
	if !strings.HasPrefix(token, "<urn:uuid:") {
		t.Fatalf("invalid lock token %q", token)
	}
	return token
}
func TestOwnedHTTPSFailedUnlockPreservesLiveLease(t *testing.T) {
	c, base, admission := ownedLeaseTLS(t)
	token := createOwnedLease(t, c, base, "Second-60")
	admission.deny.Store(true)
	status, body, _ := req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
	want(t, status, 503, body)
	admission.deny.Store(false)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "GET", "/dav/file", "", nil)
	want(t, status, 200, body)
	if body != "original" {
		t.Fatal("failed unlock permitted mutation", body)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "authorized", map[string]string{"If": "(" + token + ")"})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "after-unlock", nil)
	want(t, status, 204, body)
}
func TestOwnedHTTPSFailedRefreshDoesNotExtendLiveLease(t *testing.T) {
	c, base, admission := ownedLeaseTLS(t)
	token := createOwnedLease(t, c, base, "Second-1")
	admission.deny.Store(true)
	status, body, _ := req(t, c, base, "alice", "LOCK", "/dav/file", "", map[string]string{"If": "(" + token + ")", "Timeout": "Second-60"})
	want(t, status, 503, body)
	admission.deny.Store(false)
	time.Sleep(1200 * time.Millisecond)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "after-original-expiry", nil)
	want(t, status, 204, body)
}
func TestOwnedHTTPSCommittedRefreshExtendsLiveLease(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	token := createOwnedLease(t, c, base, "Second-1")
	status, body, _ := req(t, c, base, "alice", "LOCK", "/dav/file", "", map[string]string{"If": "(" + token + ")", "Timeout": "Second-60"})
	want(t, status, 200, body)
	time.Sleep(1200 * time.Millisecond)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "bob", "PUT", "/dav/file", "bob-isolated", nil)
	want(t, status, 201, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
	want(t, status, 204, body)
}

func TestOwnedHTTPSPreparationOrCommitFailureCannotPublishUnlock(t *testing.T) {
	for _, phase := range []string{"prepare", "commit"} {
		t.Run(phase, func(t *testing.T) {
			c, base, admission := ownedLeaseTLS(t)
			token := createOwnedLease(t, c, base, "Second-60")
			if phase == "prepare" {
				admission.failPrepare.Store(true)
			} else {
				admission.failCommit.Store(true)
			}
			status, body, _ := req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
			want(t, status, 503, body)
			admission.failPrepare.Store(false)
			admission.failCommit.Store(false)
			status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
			want(t, status, 423, body)
			status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
			want(t, status, 204, body)
		})
	}
}

type leaseHTTPResult struct {
	status int
	body   string
	err    error
}

func leaseAsync(c *http.Client, base, method, name, body string, headers map[string]string) <-chan leaseHTTPResult {
	result := make(chan leaseHTTPResult, 1)
	go func() {
		r, err := http.NewRequest(method, base+name, strings.NewReader(body))
		if err != nil {
			result <- leaseHTTPResult{err: err}
			return
		}
		r.SetBasicAuth("alice", "synthetic-owned-secret")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		response, err := c.Do(r)
		if err != nil {
			result <- leaseHTTPResult{err: err}
			return
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		result <- leaseHTTPResult{response.StatusCode, string(data), err}
	}()
	return result
}
func leaseResult(t *testing.T, results <-chan leaseHTTPResult, status int) {
	t.Helper()
	select {
	case r := <-results:
		if r.err != nil {
			t.Fatal(r.err)
		}
		want(t, r.status, status, r.body)
	case <-time.After(3 * time.Second):
		t.Fatal("owned HTTPS request did not complete")
	}
}
func TestOwnedHTTPSConcurrentMutationCannotObserveUncommittedUnlock(t *testing.T) {
	c, base, admission := ownedLeaseTLS(t)
	token := createOwnedLease(t, c, base, "Second-60")
	pause := &leasePause{make(chan struct{}), make(chan struct{})}
	admission.pause.Store(pause)
	t.Cleanup(func() {
		select {
		case <-pause.release:
		default:
			close(pause.release)
		}
	})
	unlock := leaseAsync(c, base, "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": token})
	select {
	case <-pause.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("final admission not reached")
	}
	put := leaseAsync(c, base, "PUT", "/dav/file", "must-not-write", nil)
	select {
	case r := <-put:
		close(pause.release)
		t.Fatalf("concurrent request escaped exclusive snapshot: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	admission.deny.Store(true)
	close(pause.release)
	leaseResult(t, unlock, 503)
	leaseResult(t, put, 423)
	admission.deny.Store(false)
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "authorized", map[string]string{"If": "(" + token + ")"})
	want(t, status, 204, body)
}
func TestOwnedHTTPSTransactionPreservesOtherLocksSubjectsAndFiveMinuteCap(t *testing.T) {
	c, base, admission := ownedLeaseTLS(t)
	first := createOwnedLease(t, c, base, "Infinite")
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/second", "second", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/second", leaseInfo, map[string]string{"Timeout": "Second-99999"})
	want(t, status, 200, body)
	if !strings.Contains(body, "Second-300") {
		t.Fatal("creation exceeds cap", body)
	}
	second := h.Get("Lock-Token")
	admission.deny.Store(true)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": first})
	want(t, status, 503, body)
	admission.deny.Store(false)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/second", "must-not-write", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/second", "authorized", map[string]string{"If": "(" + second + ")"})
	want(t, status, 204, body)
	// The copied lock table must preserve both original external tokens, and
	// another authenticated subject cannot use one of them in its own namespace.
	status, body, _ = req(t, c, base, "bob", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": first})
	want(t, status, 409, body)
	status, body, _ = req(t, c, base, "alice", "LOCK", "/dav/file", "", map[string]string{"If": "(" + first + ")", "Timeout": "Infinite"})
	want(t, status, 200, body)
	if !strings.Contains(body, "Second-300") {
		t.Fatal("refresh exceeds cap", body)
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "must-not-write", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": first})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/second", "still-locked", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/second", "", map[string]string{"Lock-Token": second})
	want(t, status, 204, body)
}

func TestOwnedHTTPSTimeoutNormalizationDoesNotRepairMalformedInput(t *testing.T) {
	c, base, _ := ownedLeaseTLS(t)
	cases := []struct {
		raw     string
		seconds string
	}{
		{"", "300"}, {"Infinite", "300"}, {" Infinite , Second-1", "300"},
		{"Second-99999", "300"}, {"Second-00099999", "300"}, {"Second-4294967295", "300"},
		{"Second-1, Infinite", "1"}, {"Second-300", "300"},
		{" ", "300"}, {"Second-4294967296", ""}, {"Second-999999999999999999999", ""},
		{"Second-+999", ""}, {"Second--999", ""}, {"Second-300.5", ""},
		{"second-999", ""}, {"Second-99999x", ""}, {"Infinity", ""},
	}
	for i, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			name := "/dav/timeout-" + strconv.Itoa(i)
			status, body, h := req(t, c, base, "alice", "LOCK", name, leaseInfo, map[string]string{"Timeout": tc.raw})
			if tc.seconds == "" {
				want(t, status, 400, body)
				status, body, _ = req(t, c, base, "alice", "GET", name, "", nil)
				want(t, status, 404, body)
			} else {
				want(t, status, 201, body)
				if !strings.Contains(body, "<D:timeout>Second-"+tc.seconds+"</D:timeout>") {
					t.Fatal("wrong admitted timeout", body)
				}
				status, body, _ = req(t, c, base, "alice", "UNLOCK", name, "", map[string]string{"Lock-Token": h.Get("Lock-Token")})
				want(t, status, 204, body)
			}
		})
	}
	for i, first := range []string{"Second-99999", "Second-1", "Second-+999"} {
		r, err := http.NewRequest("LOCK", base+"/dav/duplicate-"+strconv.Itoa(i), strings.NewReader(leaseInfo))
		if err != nil {
			t.Fatal(err)
		}
		r.SetBasicAuth("alice", "synthetic-owned-secret")
		r.Header.Add("Timeout", first)
		r.Header.Add("Timeout", "Infinite")
		response, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			want(t, response.StatusCode, 400, string(data))
			continue
		}
		want(t, response.StatusCode, 201, string(data))
		seconds := "300"
		if i == 1 {
			seconds = "1"
		}
		if !strings.Contains(string(data), "<D:timeout>Second-"+seconds+"</D:timeout>") {
			t.Fatal("duplicate-header compatibility changed", string(data))
		}
	}
}
