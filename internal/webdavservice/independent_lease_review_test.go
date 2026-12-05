package webdavservice

import (
	"golang.org/x/net/webdav"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func independentLeaseTLS(t *testing.T) (*Service, *http.Client, string) {
	t.Helper()
	svc, _, _, _ := fixture(t)
	original := svc.cfg.Authority
	svc.cfg.Authority = func(r *http.Request) (Access, error) {
		if user, _, _ := r.BasicAuth(); user == "denied-at-commit" {
			return deniedAdmissionAccess{testAccess: testAccess{"alice"}, attempts: new(atomic.Int32)}, nil
		}
		return original(r)
	}
	ts := httptest.NewTLSServer(svc)
	t.Cleanup(ts.Close)
	return svc, ts.Client(), ts.URL
}

func independentLeaseState(t *testing.T, svc *Service, token string) (bool, time.Time) {
	t.Helper()
	svc.mu.Lock()
	ls := svc.locks["alice"]
	svc.mu.Unlock()
	if ls == nil {
		return false, time.Time{}
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	value, ok := ls.leases[token]
	return ok, value.expires
}

const independentLockXML = `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`

func independentCreateLease(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, header := req(t, c, base, "alice", "LOCK", "/dav/file", independentLockXML, map[string]string{"Depth": "0", "Timeout": "Second-60", "Content-Type": "application/xml"})
	want(t, status, 200, body)
	token := strings.Trim(header.Get("Lock-Token"), "<>")
	if !strings.HasPrefix(token, "urn:uuid:") {
		t.Fatal("successful LOCK did not issue an opaque token")
	}
	return token
}

func TestIndependentOwnedHTTPSRejectedUnlockPreservesOriginalTokenAndExpiry(t *testing.T) {
	svc, c, base := independentLeaseTLS(t)
	token := independentCreateLease(t, c, base)
	exists, expiry := independentLeaseState(t, svc, token)
	if !exists {
		t.Fatal("positive LOCK did not publish")
	}
	status, body, _ := req(t, c, base, "denied-at-commit", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": "<" + token + ">"})
	want(t, status, 503, body)
	exists, after := independentLeaseState(t, svc, token)
	if !exists || !after.Equal(expiry) {
		t.Fatal("rejected UNLOCK changed the original live lease")
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "unauthorized replacement", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "UNLOCK", "/dav/file", "", map[string]string{"Lock-Token": "<" + token + ">"})
	want(t, status, 204, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "authorized replacement", nil)
	want(t, status, 204, body)
}

func TestIndependentOwnedHTTPSRejectedRefreshPreservesExactExpiry(t *testing.T) {
	svc, c, base := independentLeaseTLS(t)
	token := independentCreateLease(t, c, base)
	_, expiry := independentLeaseState(t, svc, token)
	headers := map[string]string{"If": "(<" + token + ">)", "Timeout": "Second-300"}
	status, body, _ := req(t, c, base, "denied-at-commit", "LOCK", "/dav/file", "", headers)
	want(t, status, 503, body)
	exists, after := independentLeaseState(t, svc, token)
	if !exists || !after.Equal(expiry) {
		t.Fatal("rejected refresh changed the original exact expiry")
	}
	status, body, _ = req(t, c, base, "alice", "LOCK", "/dav/file", "", headers)
	want(t, status, 200, body)
	exists, after = independentLeaseState(t, svc, token)
	if !exists || !after.After(expiry) {
		t.Fatal("authorized refresh did not extend the original lease")
	}
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "still locked", nil)
	want(t, status, 423, body)
	status, body, _ = req(t, c, base, "alice", "PUT", "/dav/file", "token authorizes replacement", map[string]string{"If": "(<" + token + ">)"})
	want(t, status, 204, body)
}

func TestIndependentLeaseSnapshotPreservesAbsoluteExpiryAndIndependentLibraryNodes(t *testing.T) {
	now := time.Date(2026, 11, 17, 15, 0, 0, 0, time.UTC)
	source := newLeaseSystem()
	expired, err := source.Create(now, webdav.LockDetails{Root: "/expired", Duration: 10 * time.Second, ZeroDepth: true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.Create(now, webdav.LockDetails{Root: "/file", Duration: time.Minute, ZeroDepth: true, OwnerXML: "opaque fixture owner"})
	if err != nil {
		t.Fatal(err)
	}
	original := source.leases[token]
	candidate, err := source.snapshot(now.Add(30 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := candidate.leases[expired]; ok {
		t.Fatal("snapshot revived expired lease")
	}
	if _, ok := source.leases[expired]; !ok {
		t.Fatal("snapshot modified published source collection")
	}
	if len(candidate.leases) != 1 || !candidate.leases[token].expires.Equal(original.expires) || candidate.leases[token].details != original.details {
		t.Fatal("snapshot changed external token, absolute expiry or metadata")
	}
	if _, err = candidate.Refresh(now.Add(31*time.Second), token, 90*time.Second); err != nil {
		t.Fatal(err)
	}
	if !source.leases[token].expires.Equal(original.expires) {
		t.Fatal("candidate refresh changed original expiry")
	}
	if err = candidate.Unlock(now.Add(32*time.Second), token); err != nil {
		t.Fatal(err)
	}
	release, err := source.Confirm(now.Add(59*time.Second), "/file", "", webdav.Condition{Token: token})
	if err != nil {
		t.Fatal("candidate unlock changed original library node", err)
	}
	release()
	if _, err = source.Confirm(now.Add(60*time.Second), "/file", "", webdav.Condition{Token: token}); err == nil {
		t.Fatal("original lease exceeded its exact absolute expiry")
	}
}
