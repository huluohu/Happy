package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"net/http/httptest"
	"strings"
	"testing"
)

const syntheticServerPolicy = `{"version":1,"source":"project synthetic HTTP fixtures","license":"CC0 test data","entries":["synthetic known blocked value"]}`

func credentialServer(t *testing.T) *Server {
	t.Helper()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
	if e != nil {
		t.Fatal(e)
	}
	return enrolledFixtureOptions(t, core.OpenOptions{PasswordPolicy: policy}, identity.Account{Username: "fixture-reader", DisplayName: "Read fixture", Role: "viewer", Scoped: true})
}
func TestCredentialHTTPCreateReviewConfirmAndRealLogin(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	body := `{"operation":"create","username":"new-fixture","displayName":"New fixture","role":"viewer","scoped":true,"serviceNames":[],"disabled":false,"currentPassword":"synthetic enrolled server fixture","newPassword":"independent newly chosen fixture secret","confirmPassword":"independent newly chosen fixture secret"}`
	w := request(s, "POST", "/api/account/credential-preview", body, cookie)
	if w.Code != 200 {
		t.Fatal("new credential preview unavailable", w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(w.Body.String(), "independent newly chosen") || strings.Contains(w.Body.String(), "$argon2id$") {
		t.Fatal("secret entered public review")
	}
	exec := fmt.Sprintf(`{"planId":%q,"key":"synthetic-http-create","confirm":false}`, plan.ID)
	if w = request(s, "POST", "/api/account/credential-execute", exec, cookie); w.Code != 400 {
		t.Fatal("unconfirmed create accepted", w.Code)
	}
	exec = strings.Replace(exec, `"confirm":false`, `"confirm":true`, 1)
	if w = request(s, "POST", "/api/account/credential-execute", exec, cookie); w.Code != 200 {
		t.Fatal("confirmed create failed", w.Code, w.Body.String())
	}
	mode := request(s, "GET", "/api/auth/mode", "", nil)
	w = request(s, "POST", "/api/login", `{"username":"new-fixture","password":"independent newly chosen fixture secret"}`, mode.Result().Cookies()[0])
	if w.Code != 200 {
		t.Fatal("created account cannot actually sign in", w.Code)
	}
	if w = request(s, "GET", "/api/account/list", "", w.Result().Cookies()[0]); w.Code != 403 {
		t.Fatal("new viewer got administration", w.Code)
	}
}
func TestCredentialHTTPStrictSecretIngressAndRevokedSession(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	list := request(s, "GET", "/api/account/list", "", cookie)
	var accounts core.AccountsState
	json.Unmarshal(list.Body.Bytes(), &accounts)
	body := fmt.Sprintf(`{"operation":"password","targetId":%q,"currentPassword":"synthetic enrolled server fixture","newPassword":"independent replacement chosen phrase","confirmPassword":"independent replacement chosen phrase"}`, accounts.Accounts[0].ID)
	for _, bad := range []string{`{}`, strings.ReplaceAll(body, "independent replacement chosen phrase", `independent \ud800 replacement phrase`), strings.Replace(body, `"operation":"password"`, `"operation":"create"`, 1), strings.Replace(body, `"targetId":`, `"username":"leak","targetId":`, 1), strings.Replace(body, `"newPassword":"independent replacement chosen phrase"`, `"newPassword":null`, 1), strings.Replace(body, `"confirmPassword":"independent replacement chosen phrase"`, `"confirmPassword":"different fixture"`, 1), strings.Replace(body, `"operation":"password"`, `"operation":"password","operation":"password"`, 1)} {
		w := request(s, "POST", "/api/account/credential-preview", bad, cookie)
		if w.Code != 400 || strings.Contains(w.Body.String(), "fixture secret") {
			t.Fatal("secret ingress accepted/leaked", w.Code)
		}
	}
	reader := namedProfileLogin(t, s, "fixture-reader")
	if w := request(s, "POST", "/api/account/credential-preview", body, reader); w.Code != 403 {
		t.Fatal("viewer changed account credential", w.Code)
	}
	// The reader login replaces the browser intent, so fetch a fresh real owner session.
	cookie = namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "POST", "/api/account/credential-preview", body, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	json.Unmarshal(w.Body.Bytes(), &plan)
	request(s, "POST", "/api/logout", `{}`, cookie)
	exec := fmt.Sprintf(`{"planId":%q,"key":"revoked-secret","confirm":true}`, plan.ID)
	if w = request(s, "POST", "/api/account/credential-execute", exec, cookie); w.Code != 401 {
		t.Fatal("logged-out secret approval executed", w.Code)
	}
}

func TestCredentialHTTPPasswordWriteInvalidatesOldLoginAndSession(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "GET", "/api/account/list", "", cookie)
	var list core.AccountsState
	json.Unmarshal(w.Body.Bytes(), &list)
	body := fmt.Sprintf(`{"operation":"password","targetId":%q,"currentPassword":"synthetic enrolled server fixture","newPassword":"independent replacement chosen phrase","confirmPassword":"independent replacement chosen phrase"}`, list.Accounts[0].ID)
	w = request(s, "POST", "/api/account/credential-preview", body, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	json.Unmarshal(w.Body.Bytes(), &plan)
	execute := fmt.Sprintf(`{"planId":%q,"key":"http-password-write","confirm":true}`, plan.ID)
	if w = request(s, "POST", "/api/account/credential-execute", execute, cookie); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 {
		t.Fatal("old session authorized", w.Code)
	}
	mode := request(s, "GET", "/api/auth/mode", "", nil)
	w = request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, mode.Result().Cookies()[0])
	if w.Code != 401 {
		t.Fatal("old credential worked", w.Code)
	}
	mode = request(s, "GET", "/api/auth/mode", "", nil)
	w = request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"independent replacement chosen phrase"}`, mode.Result().Cookies()[0])
	if w.Code != 200 {
		t.Fatal("new credential failed", w.Code)
	}
}

func TestAccountCredentialJSONPreservesValidPairsAndLiteralEscapes(t *testing.T) {
	raw := `{"operation":"password","targetId":"` + strings.Repeat("a", 64) + `","currentPassword":"current literal \\ud800","newPassword":"independent \ud83d\ude00 chosen phrase","confirmPassword":"independent \ud83d\ude00 chosen phrase"}`
	request := httptest.NewRequest("POST", "/api/account/credential-preview", strings.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	input, ok := decodeAccountInput(httptest.NewRecorder(), request, "credential-preview")
	if !ok || input.data.newPassword != "independent 😀 chosen phrase" || input.data.password != `current literal \ud800` {
		t.Fatal("valid Unicode/escape content changed")
	}
}
