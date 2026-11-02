package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"strings"
	"testing"
)

func TestAccountAccessHTTPAndImmediateSessionRevocation(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer"})
	owner := namedProfileLogin(t, s, "fixture-owner")
	reader := namedProfileLogin(t, s, "fixture-reader")
	w := request(s, "GET", "/api/account/list", "", owner)
	if w.Code != 200 {
		t.Fatal("list unavailable", w.Code)
	}
	var list core.AccountsState
	if e := json.Unmarshal(w.Body.Bytes(), &list); e != nil {
		t.Fatal(e)
	}
	target := ""
	for _, a := range list.Accounts {
		if a.Username == "fixture-reader" {
			target = a.ID
		}
	}
	if target == "" || strings.Contains(w.Body.String(), "$argon2id$") {
		t.Fatal("bad safe list")
	}
	if w = request(s, "GET", "/api/account/list", "", reader); w.Code != 403 {
		t.Fatal("viewer list", w.Code)
	}
	body := fmt.Sprintf(`{"operation":"access","targetId":%q,"role":"viewer","disabled":true,"currentPassword":"synthetic enrolled server fixture"}`, target)
	w = request(s, "POST", "/api/account/access-preview", body, owner)
	if w.Code != 200 {
		t.Fatal("admin preview", w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	json.Unmarshal(w.Body.Bytes(), &plan)
	exec := fmt.Sprintf(`{"planId":%q,"key":"synthetic-access-key","confirm":true}`, plan.ID)
	w = request(s, "POST", "/api/account/access-execute", exec, owner)
	if w.Code != 200 {
		t.Fatal("admin execute", w.Code, w.Body.String())
	}
	if w = request(s, "GET", "/api/account/me", "", reader); w.Code != 401 {
		t.Fatal("disabled session remained valid", w.Code)
	}
	if w = request(s, "GET", "/api/account/me", "", owner); w.Code != 200 {
		t.Fatal("unaffected owner logged out", w.Code)
	}
	for _, raw := range []string{`{}`, strings.Replace(body, `"disabled":true`, `"disabled":null`, 1), strings.Replace(body, `"disabled":true`, `"disabled":true,"role":"owner"`, 1), strings.Replace(body, `"operation":"access"`, `"operation":"profile"`, 1)} {
		if w = request(s, "POST", "/api/account/access-preview", raw, owner); w.Code != 400 {
			t.Fatal("bad admin input accepted", w.Code)
		}
	}
}
