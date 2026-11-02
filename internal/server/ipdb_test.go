package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestIPDBServerRealImportApprovalLookupScope(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	data, e := os.ReadFile("../core/testdata/ipdb/v4.xdb")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(map[string]any{"name": "ip-test", "source": "Synthetic fixture", "license": "Project authored", "data": data})
	if w := request(s, "POST", "/api/ipdb/preview", string(body), nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(s, "POST", "/api/ipdb/preview", string(body), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	json.Unmarshal(w.Body.Bytes(), &plan)
	if w = request(s, "POST", "/api/ipdb/query", `{"name":"ip-test","address":"192.0.2.1"}`, cookie); w.Code != 400 {
		t.Fatal("unapproved data activated", w.Code)
	}
	execute, _ := json.Marshal(map[string]any{"planId": plan.ID, "key": "ip-test-key", "confirm": false})
	if w = request(s, "POST", "/api/execute", string(execute), cookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	execute, _ = json.Marshal(map[string]any{"planId": plan.ID, "key": "ip-test-key", "confirm": true})
	if w = request(s, "POST", "/api/execute", string(execute), cookie); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/ipdb/query", `{"name":"ip-test","address":"192.0.2.1"}`, cookie)
	var result core.IPDBLookup
	json.Unmarshal(w.Body.Bytes(), &result)
	if w.Code != 200 || result.Region != "TEST|Documentation|Synthetic" || result.Database.SHA256 != plan.After.Database.SHA256 || result.Version != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	id := "scope-test"
	s.sessions[id] = session{core.Principal{Actor: "viewer", Session: id, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"other": true}}, time.Now().Add(time.Minute)}
	scoped := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	if w = request(s, "POST", "/api/ipdb/query", `{"name":"ip-test","address":"192.0.2.1"}`, scoped); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w = request(s, "POST", "/api/ipdb/preview", string(body), scoped); w.Code != 403 {
		t.Fatal(w.Code)
	}
	for _, input := range []string{`{"name":"ip-test","address":"example.test"}`, `{"name":"ip-test","address":"192.0.2.1","url":"https://example.test"}`} {
		if w = request(s, "POST", "/api/ipdb/query", input, cookie); w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, input := range []string{`{"name":"bad","data":"bad base64"}`, `{"name":"bad","data":"","path":"/etc/passwd"}`} {
		if w = request(s, "POST", "/api/ipdb/preview", input, cookie); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	s.importBudget <- struct{}{}
	if w = request(s, "POST", "/api/ipdb/preview", string(body), cookie); w.Code != 429 {
		t.Fatal(w.Code)
	}
	<-s.importBudget
}

func TestIPDBResolveAndRestoreRoutesUseRealGatewayAndStrictACL(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	data, e := os.ReadFile("../core/testdata/ipdb/v4.xdb")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(map[string]any{"name": "ordered", "source": "Synthetic old", "license": "Project authored", "data": data, "priority": 1})
	w := request(s, "POST", "/api/ipdb/preview", string(body), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var old core.Plan
	json.Unmarshal(w.Body.Bytes(), &old)
	if old.After.IPDBPriority != 1 {
		t.Fatal(old)
	}
	apply := func(p core.Plan, key string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"planId": p.ID, "key": key, "confirm": true})
		w := request(s, "POST", "/api/execute", string(b), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	apply(old, "old-version")
	body, _ = json.Marshal(map[string]any{"name": "ordered", "source": "Synthetic new", "license": "Project authored", "data": data, "priority": 2})
	w = request(s, "POST", "/api/ipdb/preview", string(body), cookie)
	var newer core.Plan
	json.Unmarshal(w.Body.Bytes(), &newer)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	apply(newer, "new-version")
	if w = request(s, "POST", "/api/ipdb/resolve", `{"address":"192.0.2.8"}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = request(s, "POST", "/api/ipdb/resolve", `{"address":"192.0.2.8"}`, cookie)
	var resolved core.IPDBResolution
	json.Unmarshal(w.Body.Bytes(), &resolved)
	if w.Code != 200 || !resolved.Matched || resolved.Name != "ordered" || resolved.Region != "TEST|Documentation|Synthetic" || resolved.Version != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/ipdb/restore-preview", `{"name":"ordered","version":1}`, cookie)
	var restore core.Plan
	json.Unmarshal(w.Body.Bytes(), &restore)
	if w.Code != 200 || restore.Operation != "ipdb.restore" || restore.After.IPDBPriority != 1 || restore.After.Database.Source != "Synthetic old" {
		t.Fatal(w.Code, w.Body.String())
	}
	apply(restore, "restore-version")
	w = request(s, "POST", "/api/ipdb/resolve", `{"address":"192.0.2.8"}`, cookie)
	json.Unmarshal(w.Body.Bytes(), &resolved)
	if w.Code != 200 || resolved.Version != 3 || resolved.Steps[0].Priority != 1 || resolved.Database.Source != "Synthetic old" {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, b := range []string{`{"name":"ordered"}`, `{"name":"ordered","version":-1}`, `{"name":"ordered","version":1,"sha256":"chosen-by-client"}`} {
		if w = request(s, "POST", "/api/ipdb/restore-preview", b, cookie); w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	id := "order-viewer"
	s.sessions[id] = session{core.Principal{Actor: "viewer", Session: id, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"other": true}}, time.Now().Add(time.Minute)}
	scoped := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	if w = request(s, "POST", "/api/ipdb/resolve", `{"address":"192.0.2.8"}`, scoped); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "POST", "/api/ipdb/restore-preview", `{"name":"ordered","version":1}`, scoped); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
}
