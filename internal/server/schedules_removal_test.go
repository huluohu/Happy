package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Missing route/strict admission must fail this test; no synthetic Principal.
func TestScheduleRemovalHTTPStrictAdmission(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "removal-viewer", DisplayName: "Reader", Role: "viewer"}, identity.Account{Username: "removal-scoped", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"alpha"}})
	owner := namedProfileLogin(t, s, "fixture-owner")
	viewer := namedProfileLogin(t, s, "removal-viewer")
	scoped := namedProfileLogin(t, s, "removal-scoped")
	paths := []string{"remove-preview", "remove-execute", "remove-cancel", "remove-receipt"}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			route := "/api/schedules/" + path
			if w := request(s, "POST", route, `{"secretItem":`, nil); w.Code != 401 {
				t.Fatal("auth precedence", w.Code, w.Body.String())
			}
			for _, cookie := range []*http.Cookie{viewer, scoped} {
				if w := request(s, "POST", route, `{"secretItem":`, cookie); w.Code != 403 {
					t.Fatal("owner precedence", w.Code, w.Body.String())
				}
			}
			if w := request(s, "GET", route, "", owner); w.Code != 405 {
				t.Fatal("method", w.Code, w.Body.String())
			}
			for _, raw := range []string{`{}`, `null`, `[]`, `{"planId":null}`, `{"planId":"x","planId":"x","key":"k"}`, `{"PlanID":"x","key":"k"}`, `{"planId":"x","key":"k","extra":1}`} {
				if w := request(s, "POST", route, raw, owner); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_input") {
					t.Errorf("strict %s: %d %s", raw, w.Code, w.Body.String())
				}
			}
			if w := request(s, "POST", route+"?extra=1", `{}`, owner); w.Code != 400 {
				t.Fatal("query alias", w.Code)
			}
		})
	}
	for _, raw := range []string{
		`{"version":0,"name":"alpha","revision":1}`,
		`{"version":null,"name":"alpha","revision":1,"instanceId":null}`,
		`{"version":0,"name":"alpha","revision":null,"instanceId":null}`,
		`{"version":0,"name":"alpha","revision":1,"instanceId":""}`,
		`{"version":0,"name":"alpha","revision":1,"instanceId":1}`,
		`{"version":0,"name":"alpha","revision":1,"instanceId":null,"instanceId":null}`,
		`{"version":0,"name":"alpha","revision":1,"InstanceId":null}`,
		`{"version":1e0,"name":"alpha","revision":1,"instanceId":null}`,
		`{"version":0,"name":"\ud800","revision":1,"instanceId":null}`,
	} {
		if w := request(s, "POST", "/api/schedules/remove-preview", raw, owner); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_input") {
			t.Errorf("preview strict: %d %s", w.Code, w.Body.String())
		}
	}
	for _, raw := range []string{`{"planId":"x","key":"k","confirm":true}`, `{"planId":"x","key":"k","confirm":false}`} {
		if w := request(s, "POST", "/api/schedules/remove-receipt", raw, owner); w.Code != 400 {
			t.Fatal("receipt confirm accepted", w.Code)
		}
	}
	for _, confirm := range []string{"false", "null", "\"true\"", "1"} {
		raw := fmt.Sprintf(`{"planId":"x","key":"k","confirm":%s}`, confirm)
		if w := request(s, "POST", "/api/schedules/remove-execute", raw, owner); w.Code != 400 {
			t.Fatal("confirmation", w.Code)
		}
	}
	// The existing outer Host/Origin/tracked-session gate must still run.
	for _, mutate := range []func(*http.Request){func(r *http.Request) { r.Host = "other.test" }, func(r *http.Request) { r.Header.Set("Origin", "http://other.test") }, func(r *http.Request) { r.Header.Set("X-Happy-Session", "stale") }} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/schedules/remove-preview", strings.NewReader(`{}`))
		r.Header.Set("Origin", "http://127.0.0.1:16666")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(owner)
		mutate(r)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 && w.Code != 401 {
			t.Fatal("authority transport gate", w.Code)
		}
	}
}

func removalHTTPJSON(t *testing.T, s *Server, c *http.Cookie, path string, value any) *httptest.ResponseRecorder {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return request(s, "POST", path, string(raw), c)
}

func TestScheduleRemovalHTTPCapacityRecreationAndReceipts(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "other-owner", DisplayName: "Other", Role: "owner"})
	owner := namedProfileLogin(t, s, "fixture-owner")
	otherOwner := namedProfileLogin(t, s, "other-owner")
	service := core.Spec{Name: "removal-target", Listen: "127.0.0.1:18881", Target: "127.0.0.1:19881", Enabled: false}
	w := removalHTTPJSON(t, s, owner, "/api/preview", service)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var servicePlan core.Plan
	json.Unmarshal(w.Body.Bytes(), &servicePlan)
	if w = removalHTTPJSON(t, s, owner, "/api/execute", map[string]any{"planId": servicePlan.ID, "key": "removal-target", "confirm": true}); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	read := func() map[string]json.RawMessage {
		t.Helper()
		w := request(s, "GET", "/api/schedules", "", owner)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		var state map[string]json.RawMessage
		json.Unmarshal(w.Body.Bytes(), &state)
		return state
	}
	var oldPlan core.SchedulePlan
	var oldReceipt string
	save := func(name string, version int) {
		t.Helper()
		spec := map[string]any{"name": name, "type": "service_status", "service": "removal-target", "enabled": false, "timing": map[string]any{"mode": "interval", "zone": "UTC", "everySeconds": 10}, "until": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		w := removalHTTPJSON(t, s, owner, "/api/schedules/preview", map[string]any{"version": version, "spec": spec})
		if w.Code != 200 {
			t.Fatal("save preview", w.Code, w.Body.String())
		}
		var plan core.SchedulePlan
		json.Unmarshal(w.Body.Bytes(), &plan)
		w = removalHTTPJSON(t, s, owner, "/api/schedules/execute", map[string]any{"planId": plan.ID, "key": "save-" + plan.ID, "confirm": true})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if name == "slot-00" && version == 0 {
			oldPlan = plan
			oldReceipt = w.Body.String()
		}
	}
	for i := 0; i < 32; i++ {
		save(fmt.Sprintf("slot-%02d", i), i)
	}
	before := read()
	var items []struct {
		Spec       core.ScheduleSpec `json:"spec"`
		Revision   uint64            `json:"revision"`
		InstanceID *string           `json:"instanceId"`
	}
	json.Unmarshal(before["items"], &items)
	if len(items) != 32 {
		t.Fatal("capacity setup", len(items))
	}
	overflow := items[0].Spec
	overflow.Name = "slot-overflow"
	if rejected := removalHTTPJSON(t, s, owner, "/api/schedules/preview", map[string]any{"version": 32, "spec": overflow}); rejected.Code != 429 || !strings.Contains(rejected.Body.String(), "schedule_busy") {
		t.Fatal("32 definition cap", rejected.Code, rejected.Body.String())
	}
	body := map[string]any{"version": 32, "name": "slot-00", "revision": items[0].Revision, "instanceId": nil}
	w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-preview", body)
	if w.Code != 200 {
		t.Fatal("remove preview", w.Code, w.Body.String())
	}
	var plan map[string]any
	json.Unmarshal(w.Body.Bytes(), &plan)
	if plan["operation"] != "remove" || plan["instanceId"] != nil {
		t.Fatal(plan)
	}
	if got := read(); string(got["items"]) != string(before["items"]) || string(got["runs"]) != string(before["runs"]) {
		t.Fatal("preview mutation")
	}
	// Cancel consumes only the RAM review and never the definition.
	if canceled := removalHTTPJSON(t, s, owner, "/api/schedules/remove-cancel", map[string]any{"planId": plan["id"]}); canceled.Code != 200 {
		t.Fatal("cancel", canceled.Body.String())
	}
	if denied := removalHTTPJSON(t, s, owner, "/api/schedules/remove-execute", map[string]any{"planId": plan["id"], "key": "canceled-remove", "confirm": true}); denied.Code != 404 {
		t.Fatal("canceled approval reusable", denied.Code, denied.Body.String())
	}
	w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-preview", body)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	json.Unmarshal(w.Body.Bytes(), &plan)
	if denied := removalHTTPJSON(t, s, owner, "/api/schedules/remove-execute", map[string]any{"planId": plan["id"], "key": "remove-slot-00", "confirm": false}); denied.Code != 400 || !strings.Contains(denied.Body.String(), "confirmation_required") {
		t.Fatal("unconfirmed valid review", denied.Code, denied.Body.String())
	}
	if got := read(); string(got["items"]) != string(before["items"]) {
		t.Fatal("cancel/unconfirmed removed definition")
	}
	exec := map[string]any{"planId": plan["id"], "key": "remove-slot-00", "confirm": true}
	w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-execute", exec)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	receipt := w.Body.String()
	if !strings.Contains(receipt, `"operation":"remove"`) || !strings.Contains(receipt, `"status":"succeeded"`) {
		t.Fatal(receipt)
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-execute", exec); w.Body.String() != receipt {
		t.Fatal("duplicate removal changed receipt", w.Body.String())
	}
	after := read()
	if string(after["runs"]) != string(before["runs"]) {
		t.Fatal("removal altered run evidence")
	}
	save("slot-00", 33)
	after = read()
	json.Unmarshal(after["items"], &items)
	if len(items) != 32 || items[0].InstanceID == nil || len(*items[0].InstanceID) != 48 {
		t.Fatal("recreated identity", string(after["items"]))
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-execute", exec); w.Body.String() != receipt {
		t.Fatal("old removal not historical", w.Body.String())
	}
	if got := read(); string(got["items"]) != string(after["items"]) {
		t.Fatal("old removal deleted replacement")
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-receipt", map[string]any{"planId": plan["id"], "key": "remove-slot-00"}); w.Body.String() != receipt {
		t.Fatal("receipt mismatch", w.Body.String())
	}
	if denied := removalHTTPJSON(t, s, otherOwner, "/api/schedules/remove-receipt", map[string]any{"planId": plan["id"], "key": "remove-slot-00"}); denied.Code != 400 || denied.Body.String() != "{\"code\":\"schedule_receipt_missing\"}\n" {
		t.Fatal("other owner receipt", denied.Code, denied.Body.String())
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/receipt", map[string]any{"planId": oldPlan.ID, "key": "save-" + oldPlan.ID}); w.Body.String() != oldReceipt {
		t.Fatal("old save receipt altered", w.Body.String())
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/receipt", map[string]any{"planId": plan["id"], "key": "remove-slot-00"}); w.Code == 200 {
		t.Fatal("remove returned as save")
	}
	if w = removalHTTPJSON(t, s, owner, "/api/schedules/remove-receipt", map[string]any{"planId": oldPlan.ID, "key": "save-" + oldPlan.ID}); w.Code == 200 {
		t.Fatal("save returned as remove")
	}
}
