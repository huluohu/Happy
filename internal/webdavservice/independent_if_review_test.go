package webdavservice

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func independentIfTLS(t *testing.T) (*Service, *http.Client, string) {
	t.Helper()
	svc, _, _, _ := fixture(t)
	ts := httptest.NewTLSServer(svc)
	t.Cleanup(ts.Close)
	return svc, ts.Client(), ts.URL
}
func independentTag(body string) string {
	return fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(body)))
}
func independentIfLease(t *testing.T, svc *Service, token string) (bool, time.Time) {
	t.Helper()
	svc.mu.Lock()
	ls := svc.locks["alice"]
	svc.mu.Unlock()
	if ls == nil {
		return false, time.Time{}
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	v, ok := ls.leases[strings.Trim(token, "<>")]
	return ok, v.expires
}
func independentIfReady(t *testing.T, svc *Service, c *http.Client, base string) (string, string, time.Time) {
	t.Helper()
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "original", nil)
	want(t, status, 201, body)
	status, body, h := req(t, c, base, "alice", "LOCK", "/dav/file", leaseInfo, map[string]string{"Depth": "0", "Timeout": "Second-60"})
	want(t, status, 200, body)
	token := h.Get("Lock-Token")
	status, body, h = req(t, c, base, "alice", "HEAD", "/dav/file", "", nil)
	want(t, status, 200, body)
	ok, expiry := independentIfLease(t, svc, token)
	if !ok {
		t.Fatal("successful LOCK did not publish")
	}
	return token, h.Get("ETag"), expiry
}
func TestIndependentStrongContentValidatorNotJustOpaquePrefix(t *testing.T) {
	_, c, base := independentIfTLS(t)
	payload := "abcdefghij"
	status, body, h := req(t, c, base, "alice", "PUT", "/dav/file", payload, nil)
	want(t, status, 201, body)
	if h.Get("ETag") != independentTag(payload) {
		t.Fatal("PUT validator is not the actual full representation SHA256", h.Get("ETag"))
	}
	for _, method := range []string{"GET", "HEAD"} {
		status, body, h = req(t, c, base, "alice", method, "/dav/file", "", nil)
		want(t, status, 200, body)
		if h.Get("ETag") != independentTag(payload) {
			t.Fatal("inconsistent content validator", method, h.Get("ETag"))
		}
		if method == "GET" && body != payload {
			t.Fatal("hash consumed the serving descriptor", body)
		}
	}
	status, body, h = req(t, c, base, "alice", "GET", "/dav/file", "", map[string]string{"Range": "bytes=2-5"})
	want(t, status, 206, body)
	if body != "cdef" || h.Get("ETag") != independentTag(payload) {
		t.Fatal("range offset or full-representation validator changed", body, h)
	}
	status, body, _ = req(t, c, base, "alice", "PROPFIND", "/dav/file", `<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>`, map[string]string{"Depth": "0"})
	want(t, status, 207, body)
	if !strings.Contains(body, independentTag(payload)) {
		t.Fatal("DAV:getetag differs from actual bytes", body)
	}
}
func TestIndependentIfFalseConditionsPreserveExactLeaseAndBytesThenBothOrdersSucceed(t *testing.T) {
	svc, c, base := independentIfTLS(t)
	token, tag, expiry := independentIfReady(t, svc, c, base)
	conditions := []string{"(" + token + ` ["sha256-` + strings.Repeat("0", 64) + `"])`, "(" + token + " [W/" + tag + "])", "(<urn:uuid:00000000-0000-4000-8000-000000000000> [" + tag + "])"}
	for _, condition := range conditions {
		status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "must-not-publish", map[string]string{"If": condition})
		want(t, status, 412, body)
		ok, after := independentIfLease(t, svc, token)
		if !ok || !after.Equal(expiry) {
			t.Fatal("false conjunct changed original external lease/expiry")
		}
		status, body, h := req(t, c, base, "alice", "GET", "/dav/file", "", nil)
		want(t, status, 200, body)
		if body != "original" || h.Get("ETag") != tag {
			t.Fatal("false conjunct changed representation", body, h)
		}
	}
	for i, payload := range []string{"version-two", "version-three"} {
		condition := "(" + token + " [" + tag + "])"
		if i == 1 {
			condition = "([" + tag + "] " + token + ")"
		}
		status, body, h := req(t, c, base, "alice", "PUT", "/dav/file", payload, map[string]string{"If": condition})
		want(t, status, 204, body)
		tag = h.Get("ETag")
		if tag != independentTag(payload) {
			t.Fatal("successful AND returned wrong representation digest", tag)
		}
		ok, after := independentIfLease(t, svc, token)
		if !ok || !after.Equal(expiry) {
			t.Fatal("successful unrelated write refreshed/deleted live token")
		}
	}
	status, body, _ := req(t, c, base, "alice", "PUT", "/dav/file", "missing-token", nil)
	want(t, status, 423, body)
}
