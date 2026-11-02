package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"strings"
	"testing"
)

func TestAccountScopeHTTPExactMetadataAndSessionInvalidation(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer"})
	owner := namedProfileLogin(t, s, "fixture-owner")
	reader := namedProfileLogin(t, s, "fixture-reader")
	w := request(s, "GET", "/api/account/list", "", owner)
	var list core.AccountsState
	json.Unmarshal(w.Body.Bytes(), &list)
	var target string
	for _, a := range list.Accounts {
		if a.Username == "fixture-reader" {
			target = a.ID
		}
	}
	body := fmt.Sprintf(`{"operation":"scope","targetId":%q,"scoped":true,"serviceNames":[],"currentPassword":"synthetic enrolled server fixture"}`, target)
	for _, bad := range []string{strings.Replace(body, `"scoped":true`, `"scoped":null`, 1), strings.Replace(body, `"scoped":true`, `"scoped":true,"role":"owner"`, 1), strings.Replace(body, `"serviceNames":[]`, `"serviceNames":null`, 1), strings.Replace(body, `"serviceNames":[]`, `"serviceNames":["missing"]`, 1), strings.Replace(body, `"operation":"scope"`, `"operation":"access"`, 1)} {
		w = request(s, "POST", "/api/account/scope-preview", bad, owner)
		if w.Code == 200 {
			t.Fatal("malformed scope admitted")
		}
	}
	w = request(s, "POST", "/api/account/scope-preview", body, reader)
	if w.Code != 403 {
		t.Fatal("viewer preview", w.Code)
	}
	w = request(s, "POST", "/api/account/scope-preview", body, owner)
	if w.Code != 200 {
		t.Fatal("scope preview", w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	json.Unmarshal(w.Body.Bytes(), &plan)
	w = request(s, "POST", "/api/account/scope-execute", fmt.Sprintf(`{"planId":%q,"key":"scope-http-key","confirm":true}`, plan.ID), owner)
	if w.Code != 200 {
		t.Fatal("execute", w.Code, w.Body.String())
	}
	if w = request(s, "GET", "/api/account/me", "", reader); w.Code != 401 {
		t.Fatal("old scoped session survived", w.Code)
	}
	fresh := namedProfileLogin(t, s, "fixture-reader")
	if w = request(s, "GET", "/api/account/me", "", fresh); w.Code != 200 {
		t.Fatal("fresh login failed", w.Code)
	}
}
