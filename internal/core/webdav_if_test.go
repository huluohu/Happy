package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func webdavConditionalWire(t *testing.T, v *visitorReturnGatewayFixture, password, method, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	r, e := http.NewRequest(method, "https://"+v.s.HTTPHost+"/site/conditional", strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.SetBasicAuth("visitor", password)
	for k, value := range headers {
		r.Header.Set(k, value)
	}
	response, e := v.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	data, e := io.ReadAll(response.Body)
	if e != nil {
		t.Fatal(e)
	}
	return response.StatusCode, string(data), response.Header
}
func TestWebDAVSharedTLSIfANDUsesCurrentApprovedBusinessSnapshot(t *testing.T) {
	v, _ := webdavGatewayFixture(t)
	status, body, h := webdavConditionalWire(t, v, returnTLSSecret, "PUT", "original", nil)
	if status != 201 {
		t.Fatal(status, body)
	}
	initial := h.Get("ETag")
	status, body, h = webdavConditionalWire(t, v, returnTLSSecret, "LOCK", "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>", map[string]string{"Depth": "0"})
	if status != 200 {
		t.Fatal(status, body)
	}
	token := h.Get("Lock-Token")
	status, body, h = webdavConditionalWire(t, v, returnTLSSecret, "HEAD", "", nil)
	if status != 200 || h.Get("ETag") != initial {
		t.Fatal("lock changed byte validator", status, body, h)
	}
	status, body, h = webdavConditionalWire(t, v, returnTLSSecret, "PUT", "new representation", map[string]string{"If": "(" + token + " [" + initial + "])"})
	if status != 204 {
		t.Fatal("valid approved business AND rejected", status, body)
	}
	current := h.Get("ETag")
	status, body, _ = webdavConditionalWire(t, v, returnTLSSecret, "PUT", "must-not-write", map[string]string{"If": "(" + token + " [" + initial + "])"})
	if status != 412 {
		t.Fatal("stale approved business AND not false", status, body)
	}
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	status, body, _ = webdavConditionalWire(t, v, returnTLSSecret, "PUT", "must-not-write", map[string]string{"If": "(" + token + " [" + current + "])"})
	if status != 401 {
		t.Fatal("old business credential bypassed AND", status, body)
	}
	status, body, h = webdavConditionalWire(t, v, newSyntheticSecret, "PUT", "rotated authority", map[string]string{"If": "([" + current + "] " + token + ")"})
	if status != 204 {
		t.Fatal("approved stable subject lost conditional lease", status, body)
	}
	status, body, h = webdavConditionalWire(t, v, newSyntheticSecret, "GET", "", nil)
	if status != 200 || body != "rotated authority" || !strings.HasPrefix(h.Get("ETag"), "\"sha256-") {
		t.Fatal(status, body, h)
	}
}
