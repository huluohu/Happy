package server

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/localai"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLocalAIHTTPRealOwnedConsentQuery(t *testing.T) {
	engine, model := os.Getenv("HAPPY_TEST_LOCALAI_ENGINE"), os.Getenv("HAPPY_TEST_LOCALAI_MODEL")
	if engine == "" || model == "" {
		t.Skip("real fixed assets not selected; no real AI qualification")
	}
	runner, e := localai.Open(context.Background(), localai.NativeInstallation{EnginePath: engine, ModelPath: model})
	if e != nil {
		t.Fatal(e)
	}
	defer runner.Close(context.Background())
	s := enrolledFixtureOptions(t, core.OpenOptions{LocalAI: runner})
	cookie := namedProfileLogin(t, s, "fixture-owner")
	ts := httptest.NewServer(s)
	defer ts.Close()
	client := &http.Client{Timeout: 12 * time.Second}
	call := func(path string, body any, out any) int {
		raw, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequest("POST", ts.URL+"/api/assistant/local/"+path, strings.NewReader(string(raw)))
		if e != nil {
			t.Fatal(e)
		}
		req.Host = "127.0.0.1:16666"
		req.Header.Set("Origin", "http://127.0.0.1:16666")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("private response cacheable")
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 32769))
		if e != nil || len(b) > 32768 {
			t.Fatal("response bound")
		}
		if out != nil && json.Unmarshal(b, out) != nil {
			t.Fatal("bad response JSON")
		}
		return resp.StatusCode
	}
	var plan core.LocalAIReview
	if code := call("preview", core.LocalAIDraft{Question: "What is 2 + 3? Answer briefly.", ServiceNames: []string{}}, &plan); code != 200 {
		t.Fatal("preview", code)
	}
	if len(plan.Evidence) != 0 {
		t.Fatal("implicit evidence")
	}
	args := map[string]any{"planId": plan.ID, "key": "0123456789abcdef0123456789abcdef", "confirm": true}
	var job, again core.LocalAIStatus
	if code := call("execute", args, &job); code != 202 {
		t.Fatal("execute", code)
	}
	if code := call("execute", args, &again); code != 202 || again.JobID != job.JobID {
		t.Fatal("lost-response recovery")
	}
	deadline := time.Now().Add(30 * time.Second)
	var result core.LocalAIResult
	for {
		if code := call("result", map[string]string{"jobId": job.JobID}, &result); code != 200 {
			t.Fatal("result", code)
		}
		if result.Status != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("owned real query did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if result.Status != "succeeded" || result.Finish != "unspecified" || !strings.Contains(result.Text, "5") {
		t.Fatal("real bounded result failed")
	}
	s.mu.Lock()
	p := s.sessions[cookie.Value].principal
	s.mu.Unlock()
	s.gateway.RevokeAccountSession(p)
	if code := call("result", map[string]string{"jobId": job.JobID}, nil); code != 401 {
		t.Fatal("revoked result exposed", code)
	}
}
