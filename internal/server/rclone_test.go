package server

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/filebrowser"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRcloneHTTPClosedNestedIngress(t *testing.T) {
	f := fileManagementServer(t, nil)
	good := fmt.Sprintf(`{"version":0,"file":{"fileId":"f-%s","revision":1,"sha256":"%s"},"filter":{}}`, strings.Repeat("a", 32), strings.Repeat("b", 64))
	for _, raw := range []string{strings.Replace(good, `"version":0`, `"version":0,"version":0`, 1), strings.Replace(good, `"version":0`, `"Version":0`, 1), strings.Replace(good, `"filter":{}`, `"filter":{"binaryPath":"/bin/sh"}`, 1), strings.Replace(good, `"revision":1`, `"revision":1,"password":"forbidden"`, 1), strings.Replace(good, `"revision":1`, `"revision":null`, 1), strings.Replace(good, `"revision":1`, `"Revision":1`, 1), strings.Replace(good, `"filter":{}`, `"filter":{"exclude":null}`, 1), good + ` {}`, strings.Repeat(" ", 4096) + good} {
		r := f.call(t, "POST", "/api/rclone/preview", []byte(raw), "application/json")
		if r.status != 400 {
			t.Fatalf("closed input %s => %d %s", raw, r.status, r.body)
		}
	}
	r := f.call(t, "POST", "/api/rclone/execute", []byte(fmt.Sprintf(`{"reviewId":"%s","key":"k-%s","confirm":false}`, strings.Repeat("a", 48), strings.Repeat("b", 32))), "application/json")
	if r.status != 400 || !strings.Contains(string(r.body), "confirmation_required") {
		t.Fatal(r.status, string(r.body))
	}
	stamp := f.stamp
	f.stamp = ""
	r = f.call(t, "GET", "/api/rclone/capability", nil, "")
	if r.status != 401 {
		t.Fatal("stamp missing", r.status)
	}
	f.stamp = stamp
}
func TestRcloneHTTPRealPrivateFileCopyReconcile(t *testing.T) {
	binary, sha := os.Getenv("HAPPY_RCLONE_BINARY"), os.Getenv("HAPPY_RCLONE_APPROVED_SHA256")
	if !filepath.IsAbs(binary) || len(sha) != 64 {
		t.Skip("qualified official component required")
	}
	f := fileManagementServer(t, nil)
	f.initialize(t)
	item := f.publish(t, "rclone-http-&文件.txt", []byte("real HTTP custody copy"), "k-"+strings.Repeat("c", 32))
	if e := f.s.gateway.ConfigureRcloneComponent(context.Background(), core.RcloneInstallation{BinaryPath: binary, SHA256: sha, Provenance: "official Go registry v1.76.0 verified sumdb"}); e != nil {
		t.Fatal(e)
	}
	cap := f.call(t, "GET", "/api/rclone/capability", nil, "")
	if cap.status != 200 || !strings.Contains(string(cap.body), `"available":true`) {
		t.Fatal(cap.status, string(cap.body))
	}
	reply := f.json(t, "/api/rclone/preview", core.RcloneCopyRequest{Version: 0, File: filebrowser.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}})
	var review core.RcloneReview
	if reply.status != 200 || json.Unmarshal(reply.body, &review) != nil {
		t.Fatal(reply.status, string(reply.body))
	}
	t.Logf("RCLONE_UI_REVIEW=%s", reply.body)
	execute := map[string]any{"reviewId": review.ID, "key": "k-" + strings.Repeat("e", 32), "confirm": true}
	reply = f.json(t, "/api/rclone/execute", execute)
	var j core.Job
	if reply.status != 200 || json.Unmarshal(reply.body, &j) != nil {
		t.Fatal(reply.status, string(reply.body))
	}
	deadline := time.Now().Add(8 * time.Second)
	for j.Status == "running" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		reply = f.json(t, "/api/rclone/receipt", map[string]string{"jobId": j.ID})
		if reply.status != 200 || json.Unmarshal(reply.body, &j) != nil {
			t.Fatal(reply.status, string(reply.body))
		}
	}
	if j.Status != "succeeded" || j.Rclone == nil || !j.Rclone.ResultVerified {
		t.Fatal(j)
	}

	got := f.json(t, "/api/rclone/download", map[string]string{"jobId": j.ID})
	if got.status != 200 || string(got.body) != "real HTTP custody copy" || got.header.Get("Content-Type") != "application/octet-stream" || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("verified result download: %d %s", got.status, got.body)
	}
	reply = f.json(t, "/api/rclone/reconcile", map[string]string{"jobId": j.ID})
	if reply.status != 200 || !strings.Contains(string(reply.body), `"matches":true`) {
		t.Fatal(reply.status, string(reply.body))
	}
	again := f.json(t, "/api/rclone/execute", execute)
	var retried core.Job
	if again.status != 200 || json.Unmarshal(again.body, &retried) != nil || retried.ID != j.ID {
		t.Fatal(again.status, string(again.body))
	}
}

func TestRcloneDownloadClosedIngress(t *testing.T) {
	f := fileManagementServer(t, nil)
	path := "/api/rclone/download"
	for _, raw := range []string{`{}`, `{"jobId":null}`, `{"jobId":"first","jobId":"other"}`, `{"jobId":"other","destination":"not-requestable"}`} {
		if r := f.call(t, "POST", path, []byte(raw), "application/json"); r.status != 400 {
			t.Fatalf("closed download request: %d %s", r.status, r.body)
		}
	}
	job := map[string]string{"jobId": strings.Repeat("a", 48)}
	if r := f.json(t, path, job); r.status != 404 || !strings.Contains(string(r.body), "rclone_not_found") {
		t.Fatalf("unowned receipt: %d %s", r.status, r.body)
	}
	f.stamp = ""
	if r := f.json(t, path, job); r.status != 401 {
		t.Fatalf("missing session: %d %s", r.status, r.body)
	}
}
