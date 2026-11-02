package server

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestAccessLogAuthenticatedPolicyWorkflow(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	if w := request(s, "GET", "/api/access-log/policy", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(s, "GET", "/api/access-log/policy", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(w.Body.String(), `"status":"blocked"`) {
			t.Fatal("unqualified custody enabled")
		}
		return
	}
	body := `{"version":0,"policy":{"enabled":true,"retentionHours":24,"maxEntries":16}}`
	w = request(s, "POST", "/api/access-log/preview", body, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan struct {
		ID string `json:"id"`
	}
	json.Unmarshal(w.Body.Bytes(), &plan)
	execute := `{"planId":"` + plan.ID + `","key":"synthetic-idempotency-key","confirm":true}`
	if w = request(s, "POST", "/api/access-log/execute", strings.Replace(execute, `"confirm":true`, `"confirm":false`, 1), cookie); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/access-log/execute", execute, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"succeeded"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	same := request(s, "POST", "/api/access-log/execute", execute, cookie)
	if same.Code != 200 || same.Body.String() != w.Body.String() {
		t.Fatal(same.Code, same.Body.String())
	}
	if w = request(s, "POST", "/api/access-log/query", `{"limit":5}`, cookie); w.Code != 200 || !strings.Contains(w.Body.String(), `"entries":[]`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, b := range []string{`{"limit":101}`, `{"rawUrl":"SECRET"}`, `{"method":"SECRET"}`, `{"statusClass":6}`} {
		if w = request(s, "POST", "/api/access-log/query", b, cookie); w.Code != 400 {
			t.Fatal(w.Code, b, w.Body.String())
		}
	}
	w = request(s, "GET", "/api/state", "", cookie)
	if !strings.Contains(w.Body.String(), `"canManageAccessLog":true`) {
		t.Fatal(w.Body.String())
	}
}
