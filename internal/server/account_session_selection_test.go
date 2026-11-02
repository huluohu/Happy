package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"net/http"
	"strings"
	"testing"
)

func TestSelectiveSessionsHTTPExactOneOthersAndRetainedAllFamily(t *testing.T) {
	for _, mode := range []string{"one-other", "one-current", "others"} {
		t.Run(mode, func(t *testing.T) {
			s := enrolledFixture(t)
			current := namedProfileLogin(t, s, "fixture-owner")
			second := namedProfileLogin(t, s, "fixture-owner")
			third := namedProfileLogin(t, s, "fixture-owner")
			raw := request(s, "GET", "/api/account/sessions", "", second)
			var list core.SessionSubject
			if raw.Code != 200 || json.Unmarshal(raw.Body.Bytes(), &list) != nil || len(list.Sessions) != 3 {
				t.Fatal("actual session list unavailable", raw.Code)
			}
			chosen := ""
			for _, v := range list.Sessions {
				if v.Current {
					chosen = v.ID
				}
			}
			if mode == "one-current" {
				raw = request(s, "GET", "/api/account/sessions", "", current)
				json.Unmarshal(raw.Body.Bytes(), &list)
				for _, v := range list.Sessions {
					if v.Current {
						chosen = v.ID
					}
				}
			}
			kind := "one"
			if mode == "others" {
				kind = "others"
			}
			body := fmt.Sprintf(`{"operation":"sessions-selective","targetId":%q,"mode":%q,"currentPassword":"synthetic enrolled server fixture"`, list.Account.ID, kind)
			if kind == "one" {
				body += fmt.Sprintf(`,"sessionId":%q`, chosen)
			}
			body += "}"
			w := request(s, "POST", "/api/account/sessions-selective-preview", body, current)
			if w.Code != 200 {
				t.Fatal("selective preview", w.Code, w.Body.String())
			}
			var plan core.AccountPlan
			if json.Unmarshal(w.Body.Bytes(), &plan) != nil || plan.SessionSelection == nil || plan.SessionSelection.Mode != kind {
				t.Fatal("missing real scope")
			}
			if w = request(s, "GET", "/api/account/me", "", second); w.Code != 200 {
				t.Fatal("preview changed session")
			}
			exec := fmt.Sprintf(`{"planId":%q,"key":"http-selective-key","confirm":true}`, plan.ID)
			// Never consume or replay a selective plan through ALL or profile endpoints.
			for _, path := range []string{"sessions-execute", "profile-execute"} {
				if w = request(s, "POST", "/api/account/"+path, exec, current); w.Code != 409 {
					t.Fatal("wrong family consumed selective", path, w.Code)
				}
			}
			w = request(s, "POST", "/api/account/sessions-selective-execute", exec, current)
			if w.Code != 200 {
				t.Fatal("selective execute", w.Code, w.Body.String())
			}
			for _, entry := range []struct {
				cookie *http.Cookie
				denied bool
			}{{current, mode == "one-current"}, {second, mode != "one-current"}, {third, mode == "others"}} {
				got := request(s, "GET", "/api/account/me", "", entry.cookie).Code
				want := 200
				if entry.denied {
					want = 401
				}
				if got != want {
					t.Fatal("selection boundary", mode, got, want)
				}
			}
			fresh := namedProfileLogin(t, s, "fixture-owner")
			if w = request(s, "POST", "/api/account/sessions-selective-execute", exec, fresh); w.Code != 200 {
				t.Fatal("fresh receipt readback", w.Code)
			}
			if w = request(s, "GET", "/api/account/me", "", fresh); w.Code != 200 {
				t.Fatal("receipt replay changed fresh session")
			}
			if w = request(s, "POST", "/api/account/sessions-execute", exec, fresh); w.Code != 409 {
				t.Fatal("wrong-family receipt replay", w.Code)
			}
		})
	}
}

func TestSelectiveSessionsHTTPRejectsAmbiguousScope(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	raw := request(s, "GET", "/api/account/sessions", "", cookie)
	var list core.SessionSubject
	json.Unmarshal(raw.Body.Bytes(), &list)
	body := fmt.Sprintf(`{"operation":"sessions-selective","targetId":%q,"mode":"one","sessionId":%q,"currentPassword":"synthetic enrolled server fixture"}`, list.Account.ID, list.Sessions[0].ID)
	for _, bad := range []string{`{}`, strings.Replace(body, `"mode":"one"`, `"mode":null`, 1), strings.Replace(body, `"mode":"one"`, `"mode":"one","mode":"others"`, 1), strings.Replace(body, `"mode":"one"`, `"mode":"others"`, 1), strings.Replace(body, `"operation":"sessions-selective"`, `"operation":"sessions"`, 1), strings.Replace(body, `"sessionId":`, `"scoped":true,"sessionId":`, 1), strings.Replace(body, `"sessionId":`, `"SessionId":`, 1)} {
		if w := request(s, "POST", "/api/account/sessions-selective-preview", bad, cookie); w.Code != 400 {
			t.Fatal("ambiguous selective input accepted", w.Code)
		}
	}
}
