package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// Genuine existing shared-TLS listener, approved resource initializer and
// business-user credential replacement. No management principal is used as
// WebDAV authority and no fake account state or public listener is installed.
func TestWebDAVSharedTLSLeaseSurvivesCredentialRotationButNotSubjectRecreation(t *testing.T) {
	v, _ := webdavGatewayFixture(t)
	call := func(password, method string, headers map[string]string) (int, string, http.Header) {
		t.Helper()
		body := ""
		if method == "LOCK" {
			body = `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
		}
		if method == "PUT" {
			body = "must-not-write"
		}
		r, err := http.NewRequest(method, "https://"+v.s.HTTPHost+"/site/locked", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.SetBasicAuth("visitor", password)
		for k, value := range headers {
			r.Header.Set(k, value)
		}
		response, err := v.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(data), response.Header
	}
	status, body, _ := call(returnTLSSecret, "PUT", nil)
	if status != 201 {
		t.Fatal(status, body)
	}
	status, body, h := call(returnTLSSecret, "LOCK", map[string]string{"Timeout": "Second-60"})
	if status != 200 {
		t.Fatal(status, body)
	}
	token := h.Get("Lock-Token")
	if token == "" {
		t.Fatal("missing lock token")
	}
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	status, body, _ = call(returnTLSSecret, "UNLOCK", map[string]string{"Lock-Token": token})
	if status != 401 {
		t.Fatal("old credential altered lease", status, body)
	}
	status, body, _ = call(newSyntheticSecret, "PUT", nil)
	if status != 423 {
		t.Fatal("credential rotation lost existing approved subject lease", status, body)
	}
	status, body, _ = call(newSyntheticSecret, "UNLOCK", map[string]string{"Lock-Token": token})
	if status != 204 {
		t.Fatal("approved stable subject cannot unlock", status, body)
	}
	status, body, h = call(newSyntheticSecret, "LOCK", map[string]string{"Timeout": "Second-60"})
	if status != 200 {
		t.Fatal(status, body)
	}
	token = h.Get("Lock-Token")
	if token == "" {
		t.Fatal("missing replacement lock token")
	}
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "other-visitor", Password: secondUsersSecret}})
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	status, body, _ = call(newSyntheticSecret, "UNLOCK", map[string]string{"Lock-Token": token})
	if status < 400 {
		t.Fatal("recreated display name inherited retired subject lease", status, body)
	}
}
