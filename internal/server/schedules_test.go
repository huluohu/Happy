package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSchedulerHTTPCompleteTypedPolicyAndScope(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "schedule-reader", DisplayName: "Synthetic reader", Role: "viewer", Scoped: true, ServiceNames: []string{"alpha"}})
	cookie := namedProfileLogin(t, s, "fixture-owner")
	if w := request(s, "GET", "/api/schedules", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(s, "GET", "/api/schedules", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(w.Body.String(), `"status":"blocked"`) {
			t.Fatal(w.Body.String())
		}
		return
	}
	for _, name := range []string{"alpha", "private"} {
		w = request(s, "POST", "/api/preview", fmt.Sprintf(`{"name":%q,"listen":"127.0.0.1:18881","target":"127.0.0.1:19881","enabled":false}`, name), cookie)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		var p core.Plan
		json.Unmarshal(w.Body.Bytes(), &p)
		if w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":%q,"confirm":true}`, p.ID, name), cookie); w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	}
	version := 0
	for _, service := range []string{"alpha", "private"} {
		spec := core.ScheduleSpec{Name: service, Type: "service_status", Service: service, Timing: core.ScheduleTiming{Mode: "interval", Zone: "UTC", EverySeconds: 10}, Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		b, _ := json.Marshal(map[string]any{"version": version, "spec": spec})
		w = request(s, "POST", "/api/schedules/preview", string(b), cookie)
		if w.Code != 200 {
			t.Fatal("schedule endpoint", w.Code, w.Body.String())
		}
		var plan core.SchedulePlan
		json.Unmarshal(w.Body.Bytes(), &plan)
		body := fmt.Sprintf(`{"planId":%q,"key":%q,"confirm":true}`, plan.ID, "key-"+plan.ID)
		if bad := request(s, "POST", "/api/schedules/execute", strings.Replace(body, `true`, `false`, 1), cookie); bad.Code != 400 {
			t.Fatal(bad.Code)
		}
		w = request(s, "POST", "/api/schedules/execute", body, cookie)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		again := request(s, "POST", "/api/schedules/execute", body, cookie)
		if again.Body.String() != w.Body.String() {
			t.Fatal("idempotency")
		}
		version++
	}
	reader := namedProfileLogin(t, s, "schedule-reader")
	w = request(s, "GET", "/api/schedules", "", reader)
	var list core.ScheduleState
	json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list.Items) != 1 || list.Items[0].Spec.Service != "alpha" || strings.Contains(w.Body.String(), "AuthVersion") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "POST", "/api/schedules/preview", `{"version":2,"spec":{}}`, reader); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, body := range []string{`{"version":2,"spec":{"type":"shell","command":"fake"}}`, `{"spec":{}}`, `{"version":2,"unknown":true}`} {
		if w = request(s, "POST", "/api/schedules/preview", body, cookie); w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
