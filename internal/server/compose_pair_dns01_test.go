package server

import "testing"

func TestComposePairRenewalNeedsProtectedHTTPS(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	path := "/api/http/tls/compose-pair-setup"
	if w := request(s, "GET", path, "", nil); w.Code != 401 {
		t.Fatal("unauthenticated read", w.Code)
	}
	if w := request(s, "GET", path, "", login.Result().Cookies()[0]); w.Code != 403 {
		t.Fatal("plaintext setup was reachable", w.Code)
	}
}
