package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestAccountEditReceiptNativePublicContract(t *testing.T) {
	const password = "synthetic enrolled server fixture"
	const targetName = "fixture-scoped"
	const allowed = "owned-service-allowed"
	const denied = "owned-service-other"

	gateway := enrolledFixture(t, identity.Account{
		Username: targetName, DisplayName: "Scoped fixture", Role: "owner", Scoped: true,
	})
	live := httptest.NewServer(gateway)
	t.Cleanup(live.Close)
	client := live.Client()
	type response struct {
		status int
		body   json.RawMessage
		cookie *http.Cookie
	}
	hit := func(method, path string, payload any, cookie *http.Cookie, stamp string) response {
		t.Helper()
		var raw []byte
		var err error
		if payload != nil {
			raw, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		r, err := http.NewRequest(method, live.URL+"/api/"+path, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		// The listener uses a random test port; middleware still checks the
		// exact configured logical Host and Origin.
		r.Host = "127.0.0.1:16666"
		r.Header.Set("Origin", "http://127.0.0.1:16666")
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		w, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Body.Close()
		out := response{status: w.StatusCode}
		if err = json.NewDecoder(w.Body).Decode(&out.body); err != nil {
			t.Fatalf("%s response JSON: %v", path, err)
		}
		if cookies := w.Cookies(); len(cookies) > 0 {
			out.cookie = cookies[0]
		}
		return out
	}
	checked := func(resp response, want int, out any) {
		t.Helper()
		if resp.status != want {
			t.Fatalf("HTTP %d, want %d", resp.status, want)
		}
		if out != nil {
			if err := json.Unmarshal(resp.body, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	login := func(username string) *http.Cookie {
		t.Helper()
		mode := hit("GET", "auth/mode", nil, nil, "")
		checked(mode, 200, nil)
		resp := hit("POST", "login", map[string]string{
			"username": username, "password": password,
		}, mode.cookie, "")
		checked(resp, 200, nil)
		if resp.cookie == nil || resp.cookie.Name != core.ManagementCookieName {
			t.Fatal("real management session cookie missing")
		}
		return resp.cookie
	}
	type publicState struct {
		core.State
		SessionStamp      string
		CanManageAccounts bool
	}
	state := func(cookie *http.Cookie, stamp string) publicState {
		t.Helper()
		var v publicState
		checked(hit("GET", "state", nil, cookie, stamp), 200, &v)
		if len(v.SessionStamp) != 64 {
			t.Fatal("missing actual session stamp")
		}
		return v
	}
	mutation := func(plan, key string, confirm bool) map[string]any {
		return map[string]any{"planId": plan, "key": key, "confirm": confirm}
	}
	owner := login("fixture-owner")
	ownerState := state(owner, "")
	if !ownerState.CanManageAccounts {
		t.Fatal("owner lacks management authority")
	}
	stamp := ownerState.SessionStamp
	for i, name := range []string{allowed, denied} {
		var plan core.Plan
		var job core.Job
		checked(hit("POST", "preview", core.Spec{
			Name: name, Enabled: false, Listen: []string{"127.0.0.1:19181", "127.0.0.1:19182"}[i],
			Target: "127.0.0.1:19183",
		}, owner, stamp), 200, &plan)
		checked(hit("POST", "execute", mutation(plan.ID, name, true), owner, stamp), 200, &job)
		if job.Status != "succeeded" {
			t.Fatal("disabled fixture definition was not installed")
		}
	}
	var book core.AccountsState
	checked(hit("GET", "account/list", nil, owner, stamp), 200, &book)
	target := slices.IndexFunc(book.Accounts, func(a identity.Account) bool {
		return a.Username == targetName
	})
	if target < 0 {
		t.Fatal("owned scoped fixture account missing")
	}
	id := book.Accounts[target].ID
	targetCookie := login(targetName)
	targetState := state(targetCookie, "")
	if targetState.CanManageAccounts || len(targetState.Services) != 0 {
		t.Fatal("initial scoped owner got ungranted account or service access")
	}
	for _, family := range []string{"scope", "access"} {
		payload := map[string]any{
			"operation": family, "targetId": id, "currentPassword": password,
		}
		if family == "scope" {
			payload["scoped"] = true
			payload["serviceNames"] = []string{allowed}
		} else {
			payload["role"] = "viewer"
			payload["disabled"] = false
		}
		var plan core.AccountPlan
		checked(hit("POST", "account/"+family+"-preview", payload, targetCookie, targetState.SessionStamp), 403, nil)
		checked(hit("POST", "account/"+family+"-preview", payload, owner, stamp), 200, &plan)
		if plan.Operation != "identity."+family || !plan.After.Scoped ||
			!slices.Equal(plan.After.ServiceNames, []string{allowed}) ||
			plan.After.Revision != plan.Before.Revision+1 || plan.After.AuthVersion != plan.Before.AuthVersion+1 {
			t.Fatal("review does not represent the requested narrow account change")
		}
		if family == "access" && (plan.Before.Role != "owner" || plan.After.Role != "viewer") {
			t.Fatal("review does not represent a scoped demotion")
		}
		path := "account/" + family + "-execute"
		key := "owned-authenticated-contract-" + family
		checked(hit("POST", path, mutation(plan.ID, key, false), owner, stamp), 400, nil)
		var direct, replay core.Job
		checked(hit("POST", path, mutation(plan.ID, key, true), owner, stamp), 200, &direct)
		checked(hit("POST", path, mutation(plan.ID, key, true), owner, stamp), 200, &replay)
		if !reflect.DeepEqual(direct, replay) {
			t.Fatal("identical key did not return the same original receipt")
		}
		checked(hit("GET", "state", nil, targetCookie, targetState.SessionStamp), 401, nil)

		projected := state(owner, stamp)
		if !projected.CanManageAccounts || projected.SessionStamp != stamp {
			t.Fatal("original unscoped owner session was unexpectedly retired")
		}
		var matching []core.Job
		for _, job := range projected.Jobs {
			if job.PlanID == plan.ID {
				matching = append(matching, job)
			}
		}
		if len(matching) != 1 {
			t.Fatalf("expected one projected job for reviewed plan, got %d", len(matching))
		}
		job := matching[0]
		if _, err := hex.DecodeString(job.ID); len(job.ID) != 48 || err != nil ||
			job.ID != direct.ID || job.Operation != plan.Operation || job.Digest != plan.Digest ||
			job.Version != plan.Version || job.Status != "succeeded" || job.Actor == direct.Actor {
			t.Fatal("authorized job projection disagrees with reviewed operation/digest/version or lacks actor redaction")
		}
		var audit core.AuditPage
		query := core.AuditQuery{Action: plan.Operation, Status: "succeeded"}
		checked(hit("POST", "audit/query", query, owner, stamp), 200, &audit)
		// The authorized audit projects a separate job pseudonym on purpose;
		// the raw job ID from state belongs to the Recent Changes projection.
		if len(audit.Entries) != 1 || !strings.HasPrefix(audit.Entries[0].JobID, "job-") ||
			audit.Entries[0].JobID == job.ID || audit.Entries[0].Action != job.Operation ||
			audit.Entries[0].Actor != job.Actor || !audit.Entries[0].At.Equal(job.At) {
			t.Fatal("authorized audit does not represent the same action with a redacted job reference")
		}
		targetCookie = login(targetName)
		targetState = state(targetCookie, "")
		if targetState.CanManageAccounts || len(targetState.Services) != 1 ||
			targetState.Services[0].Name != allowed || targetState.Services[0].Enabled ||
			slices.ContainsFunc(targetState.Jobs, func(targetJob core.Job) bool { return targetJob.PlanID == plan.ID }) {
			t.Fatal("fresh target scope or administrator receipt visibility was wrong")
		}
		var scopedAudit core.AuditPage
		checked(hit("POST", "audit/query", query, targetCookie, targetState.SessionStamp), 200, &scopedAudit)
		if len(scopedAudit.Entries) != 0 {
			t.Fatal("scoped viewer saw administrator audit rows")
		}

		// Export only synthetic IDs and the exact fields used by the frontend
		// matcher; never print cookies, passwords, request bodies or actors.
		entry, err := json.Marshal(map[string]any{
			"plan": map[string]any{"id": plan.ID, "operation": plan.Operation, "digest": plan.Digest, "version": plan.Version},
			"job":  map[string]any{"id": job.ID, "planId": job.PlanID, "operation": job.Operation, "digest": job.Digest, "version": job.Version, "status": job.Status},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("ACCOUNT_EDIT_WITNESS %s", entry)
	}
}
