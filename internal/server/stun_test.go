package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/testfixture"
	"strings"
	"testing"
	"time"
)

func TestSTUNHTTPActualAsyncScopedOperationAndStrictInput(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	s := setup(t)
	cookie := login(t, s)
	body := fmt.Sprintf(`{"kind":"stun","name":"alpha","enabled":true,"stun":{"server":%q,"timeoutMs":1500,"attempts":2}}`, peer.Address())
	w := request(s, "POST", "/api/preview", body, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var config core.Plan
	json.Unmarshal(w.Body.Bytes(), &config)
	if w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"config","confirm":true}`, config.ID), cookie); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if peer.Requests() != 0 {
		t.Fatal("configuration contacted peer")
	}
	if w = request(s, "POST", "/api/stun/probe-preview", `{"name":"alpha"}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = request(s, "POST", "/api/stun/probe-preview", `{"name":"alpha"}`, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	json.Unmarshal(w.Body.Bytes(), &plan)
	if peer.Requests() != 0 {
		t.Fatal("preview contacted peer")
	}
	execute := fmt.Sprintf(`{"planId":%q,"key":"probe-key","confirm":true}`, plan.ID)
	if w = request(s, "POST", "/api/stun/probe-execute", strings.Replace(execute, `true`, `false`, 1), cookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = request(s, "POST", "/api/stun/probe-execute", execute, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var job core.Job
	json.Unmarshal(w.Body.Bytes(), &job)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		w = request(s, "POST", "/api/stun/probe-result", fmt.Sprintf(`{"jobId":%q}`, job.ID), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &job)
		if job.Status != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if job.Status != "succeeded" || job.STUN == nil || job.Service != "alpha" || strings.Contains(w.Body.String(), "probe-key") {
		t.Fatal(job, w.Body.String())
	}
	for _, body := range []string{`{"name":"alpha","server":"198.51.100.1:3478"}`, `{"unknown":true}`} {
		if w = request(s, "POST", "/api/stun/probe-preview", body, cookie); w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
