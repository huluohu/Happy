package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestScheduleCronRecoveryHTTPPreview(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "cron-reader", DisplayName: "Reader", Role: "viewer"})
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "POST", "/api/preview", `{"name":"cronfixture","listen":"127.0.0.1:18881","target":"127.0.0.1:19881","enabled":false}`, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var service core.Plan
	if err := json.Unmarshal(w.Body.Bytes(), &service); err != nil {
		t.Fatal(err)
	}
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"cronfixture-key","confirm":true}`, service.ID), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	body := fmt.Sprintf(`{"version":0,"spec":{"name":"cronfixture","type":"service_status","service":"cronfixture","enabled":false,"timing":{"mode":"cron","zone":"UTC","expression":"*/15 * * * *"},"until":%q}}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	w = request(s, "POST", "/api/schedules/preview", body, cookie)
	if w.Code != 200 {
		t.Fatalf("cron preview: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"expression":"*/15 * * * *"`) {
		t.Fatal("approval loses exact expression", w.Body.String())
	}
	for _, timing := range []string{
		`null`, `{"mode":"cron","zone":"UTC","expression":null}`,
		`{"mode":"cron","zone":"UTC","expression":"* * * * *","at":""}`,
		`{"mode":"cron","zone":"UTC","expression":"* * * * *","everySeconds":0}`,
		`{"mode":"daily","zone":"UTC","at":"09:00","expression":""}`,
		`{"mode":"daily","zone":"UTC","at":"09:00","everySeconds":null}`,
		`{"mode":"interval","zone":"UTC","everySeconds":10,"at":""}`,
		`{"mode":"interval","zone":"UTC","everySeconds":10,"zoneExtra":null}`,
	} {
		var input map[string]any
		json.Unmarshal([]byte(body), &input)
		spec := input["spec"].(map[string]any)
		spec["timing"] = json.RawMessage(timing)
		raw, _ := json.Marshal(input)
		bad := request(s, "POST", "/api/schedules/preview", string(raw), cookie)
		if bad.Code != 400 || !strings.Contains(bad.Body.String(), "invalid_input") {
			t.Errorf("shape %s: %d %s", timing, bad.Code, bad.Body.String())
		}
	}
	var approved core.SchedulePlan
	if err := json.Unmarshal(w.Body.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	execute := fmt.Sprintf(`{"planId":%q,"key":"cron-http-receipt","confirm":true}`, approved.ID)
	committed := request(s, "POST", "/api/schedules/execute", execute, cookie)
	if committed.Code != 200 {
		t.Fatal(committed.Code, committed.Body.String())
	}
	repeat := request(s, "POST", "/api/schedules/execute", execute, cookie)
	receipt := request(s, "POST", "/api/schedules/receipt", execute, cookie)
	if repeat.Body.String() != committed.Body.String() || receipt.Body.String() != committed.Body.String() {
		t.Fatal("HTTP receipt changed", committed.Body.String(), repeat.Body.String(), receipt.Body.String())
	}
	reader := namedProfileLogin(t, s, "cron-reader")
	denied := request(s, "POST", "/api/schedules/preview", `{"version":0,"spec":{}}`, reader)
	if denied.Code != 403 {
		t.Fatal("owner precedence", denied.Code, denied.Body.String())
	}
}
