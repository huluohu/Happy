package main

import (
	"bytes"
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Native owned subprocess acceptance, not a container or browser test.
func TestRcloneActualStartupNativeEnrollmentLoginAndCapability(t *testing.T) {
	binary, sha := os.Getenv("HAPPY_RCLONE_BINARY"), os.Getenv("HAPPY_RCLONE_APPROVED_SHA256")
	if !filepath.IsAbs(binary) || len(sha) != 64 {
		t.Skip("qualified component provisioning required")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned synthetic test","license":"CC0 test fixture","entries":["synthetic blocked value"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	password := "synthetic native rclone startup fixture"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned fixture"}, password)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := listener.Addr().String()
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+addr, "--rclone-binary="+binary, "--rclone-sha256="+sha, "--rclone-provenance=official-source-owned-fixture")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	log, e := os.Create(filepath.Join(t.TempDir(), "startup.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
		}
	}()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	base := "http://" + addr
	ready := false
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		r, e := client.Get(base + "/api/auth/mode")
		if e == nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			if r.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("native startup not ready")
	}
	uploadStage := ""
	request := func(method, path string, body []byte, stamp string) []byte {
		t.Helper()
		req, e := http.NewRequest(method, base+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", base)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if stamp != "" {
			req.Header.Set("X-Happy-Session", stamp)
		}
		if path == "/api/files/stages/body" {
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("X-Happy-File-Stage", uploadStage)
		}
		r, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		expected := 200
		if path == "/api/files/stages" {
			expected = 201
		}
		if e != nil || r.StatusCode != expected {
			t.Fatalf("%s: %d %v %s", path, r.StatusCode, e, raw)
		}
		return raw
	}
	payload, _ := json.Marshal(map[string]string{"username": "startup-owner", "password": password})
	request("POST", "/api/login", payload, "")
	var state struct {
		SessionStamp string `json:"sessionStamp"`
		Version      uint64 `json:"version"`
	}
	if e = json.Unmarshal(request("GET", "/api/state", nil, ""), &state); e != nil || state.SessionStamp == "" {
		t.Fatal("missing live session", e)
	}
	var capability struct {
		Available bool `json:"available"`
	}
	if e = json.Unmarshal(request("GET", "/api/rclone/capability", nil, state.SessionStamp), &capability); e != nil || !capability.Available {
		t.Fatal("main failed to install requested component", e)
	}
	jsonCall := func(path string, input, out any) {
		t.Helper()
		raw, e := json.Marshal(input)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(request("POST", path, raw, state.SessionStamp), out); e != nil {
			t.Fatal(path, e)
		}
	}
	var initPlan fb.InitPlan
	jsonCall("/api/files/initialize/preview", fb.InitializeRequest{Version: state.Version}, &initPlan)
	var initJob core.Job
	jsonCall("/api/files/initialize/execute", fb.InitExecuteRequest{PlanID: initPlan.ID, Key: "k-" + strings.Repeat("a", 32)}, &initJob)
	if initJob.Status != "succeeded" {
		t.Fatal("file initialization", initJob)
	}
	payload = []byte("actual native startup owned copy")
	var stage fb.Stage
	jsonCall("/api/files/stages", fb.ReserveRequest{Name: "native-owned.txt", Bytes: int64(len(payload))}, &stage)
	uploadStage = stage.ID
	if e = json.Unmarshal(request("POST", "/api/files/stages/body", payload, state.SessionStamp), &stage); e != nil || stage.Status != "ready" {
		t.Fatal("owned upload", e)
	}
	var snapshot fb.Snapshot
	if e = json.Unmarshal(request("GET", "/api/files", nil, state.SessionStamp), &snapshot); e != nil {
		t.Fatal(e)
	}
	var publish fb.Plan
	jsonCall("/api/files/preview", fb.Mutation{Operation: "publish", Version: snapshot.Version, StageID: stage.ID}, &publish)
	var fileReceipt fb.Receipt
	jsonCall("/api/files/execute", fb.ExecuteRequest{PlanID: publish.ID, Key: "k-" + strings.Repeat("b", 32)}, &fileReceipt)
	if fileReceipt.Status != "committed" {
		t.Fatal("file publication", fileReceipt.Status)
	}
	var review core.RcloneReview
	jsonCall("/api/rclone/preview", core.RcloneCopyRequest{Version: state.Version, File: fb.DownloadRequest{FileID: fileReceipt.After.ID, Revision: fileReceipt.After.Revision, SHA256: fileReceipt.After.SHA256}}, &review)
	var job core.Job
	jsonCall("/api/rclone/execute", map[string]any{"reviewId": review.ID, "key": "k-" + strings.Repeat("c", 32), "confirm": true}, &job)
	until = time.Now().Add(8 * time.Second)
	for job.Status == "running" && time.Now().Before(until) {
		time.Sleep(20 * time.Millisecond)
		jsonCall("/api/rclone/receipt", map[string]string{"jobId": job.ID}, &job)
	}
	if job.Status != "succeeded" || job.Rclone == nil || !job.Rclone.ResultVerified {
		t.Fatal("post-startup-context actual component copy", job.Status, job.Code)
	}

}
