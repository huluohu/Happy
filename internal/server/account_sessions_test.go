package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"net/http"
	"strings"
	"testing"
)

func TestSessionsListAndApprovedAllSessionRevocation(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer"})
	owner := namedProfileLogin(t, s, "fixture-owner")
	one := namedProfileLogin(t, s, "fixture-reader")
	two := namedProfileLogin(t, s, "fixture-reader")
	w := request(s, "GET", "/api/account/sessions", "", one)
	if w.Code != 200 {
		t.Fatal("session list", w.Code, w.Body.String())
	}
	var list core.SessionSubject
	if e := json.Unmarshal(w.Body.Bytes(), &list); e != nil || len(list.Sessions) != 2 {
		t.Fatal("missing sessions", e, len(list.Sessions))
	}
	currents := 0
	for _, v := range list.Sessions {
		if len(v.ID) != 48 {
			t.Fatal("not independent public ID")
		}
		if v.Current {
			currents++
		}
	}
	if currents != 1 {
		t.Fatal("current session ambiguous")
	}
	for _, cookie := range []*http.Cookie{owner, one, two} {
		if cookie.Value != "" && strings.Contains(w.Body.String(), cookie.Value) {
			t.Fatal("session secret leak")
		}
	}
	var accounts core.AccountsState
	json.Unmarshal(request(s, "GET", "/api/account/list", "", owner).Body.Bytes(), &accounts)
	ownerID := ""
	for _, a := range accounts.Accounts {
		if a.Username == "fixture-owner" {
			ownerID = a.ID
		}
	}
	if w = request(s, "GET", "/api/account/sessions?accountId="+ownerID, "", one); w.Code != 403 {
		t.Fatal("foreign session listing", w.Code)
	}
	body := fmt.Sprintf(`{"operation":"sessions","targetId":%q,"currentPassword":"synthetic enrolled server fixture"}`, list.Account.ID)
	for _, bad := range []string{strings.Replace(body, `"operation":"sessions"`, `"operation":"access"`, 1), strings.Replace(body, `"currentPassword":`, `"scoped":true,"currentPassword":`, 1), strings.Replace(body, `"targetId":`, `"targetId":null,"targetId":`, 1)} {
		if w = request(s, "POST", "/api/account/sessions-preview", bad, one); w.Code != 400 {
			t.Fatal("loose sessions input", w.Code)
		}
	}
	w = request(s, "POST", "/api/account/sessions-preview", body, one)
	if w.Code != 200 {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	json.Unmarshal(w.Body.Bytes(), &plan)
	if w = request(s, "GET", "/api/account/me", "", two); w.Code != 200 {
		t.Fatal("preview revoked")
	}
	w = request(s, "POST", "/api/account/sessions-execute", fmt.Sprintf(`{"planId":%q,"key":"session-self-revoke","confirm":true}`, plan.ID), one)
	if w.Code != 200 {
		t.Fatal("execute", w.Code, w.Body.String())
	}
	for _, cookies := range []*http.Cookie{one, two} {
		if w = request(s, "GET", "/api/account/me", "", cookies); w.Code != 401 {
			t.Fatal("revoked cookie remained", w.Code)
		}
	}
	fresh := namedProfileLogin(t, s, "fixture-reader")
	w = request(s, "GET", "/api/account/sessions", "", fresh)
	if w.Code != 200 {
		t.Fatal("fresh login", w.Code)
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Sessions) != 1 || len(list.Jobs) != 1 {
		t.Fatal("fresh sessions/receipt", len(list.Sessions), len(list.Jobs))
	}
	if w = request(s, "GET", "/api/account/me", "", owner); w.Code != 200 {
		t.Fatal("unaffected owner invalidated", w.Code)
	}
}

func TestSessionListRejectsMalformedOrAmbiguousQueries(t *testing.T) {
	s := enrolledFixture(t)
	owner := namedProfileLogin(t, s, "fixture-owner")
	for _, path := range []string{"?accountId=%zz", "?accountId=", "?unexpected=x", "?accountId=x&accountId=y", "?accountId=" + strings.Repeat("a", 64) + "&other=x"} {
		w := request(s, "GET", "/api/account/sessions"+path, "", owner)
		if w.Code != 400 {
			t.Fatal("invalid query", path, w.Code)
		}
	}
}
