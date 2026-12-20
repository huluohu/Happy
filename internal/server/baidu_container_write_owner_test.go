package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

func TestOwnedBaiduContainerWriteChoiceRefusesReadOnlyMaterial(t *testing.T) {
	slot := new(baiduContainerOwner)
	p := core.Principal{Session: "reviewed-owner"}
	post := func(action string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://localhost/", nil)
		w := httptest.NewRecorder()
		slot.enrollment(w, r, p, action)
		return w
	}
	const prep = "setup/container/sync/prepare"
	const confirm = "setup/container/sync/confirm"
	if got := post(prep).Code; got != http.StatusNotFound {
		t.Fatalf("unarmed transfer exposed write preparation: %d", got)
	}
	slot.syncEnrollment = true
	prepared := post(prep)
	var dto struct {
		Ticket string `json:"ticket"`
	}
	if prepared.Code != 200 || json.Unmarshal(prepared.Body.Bytes(), &dto) != nil || len(dto.Ticket) != 43 {
		t.Fatalf("selected write setup could not prepare: %d", prepared.Code)
	}
	if got := post("setup/container/confirm").Code; got != http.StatusPreconditionFailed {
		t.Fatalf("read-only confirmation could take write setup: %d", got)
	}
	read, err := cloudstorage.NewBaiduDirectoryBrowser("owned-app", "owned-secret", "http://127.0.0.1:8902/baidu/oauth", "/owned")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	if slot.bootstrap.stage(dto.Ticket, read, time.Now()) ||
		!slot.bootstrap.stageAccess(dto.Ticket, baiduContainerSync, read, func() { closed.Add(1) }, time.Now()) {
		t.Fatal("test could not constrain the host transport to write enrollment")
	}
	if got := post(confirm).Code; got != http.StatusPreconditionFailed ||
		slot.get(p.Session) != nil || closed.Load() != 1 {
		t.Fatalf("missing live write custody was accepted or retained: %d", got)
	}
	if got := post(confirm).Code; got != http.StatusPreconditionFailed || closed.Load() != 1 {
		t.Fatal("second confirmation reused the retired material")
	}
}

func TestOwnedBaiduContainerWriteChoiceRouteBoundary(t *testing.T) {
	for _, operation := range []string{"upload-schedule/start", "pair-schedule/start", "pair-schedule/local-stop", "verify-timed-upload-original"} {
		if managedBaiduRoute(operation) || !managedBaiduContainerSyncRoute(operation) {
			t.Fatalf("write operation crossed the managed read-only boundary: %s", operation)
		}
	}
	for _, operation := range []string{"setup/mode", "begin", "write/commit", "admin/export", "upload-schedule/start/other"} {
		if managedBaiduContainerSyncRoute(operation) {
			t.Fatalf("unrecognized operation admitted: %s", operation)
		}
	}
}

func TestOwnedBaiduContainerWriteChoiceUsesExactOwnerScheduleSource(t *testing.T) {
	p, err := cloudstorage.NewBaiduDirectoryBrowser("owned-app", "owned-secret", "http://127.0.0.1:8902/baidu/oauth", "/owned")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{containerBaidu: &baiduContainerOwner{current: &baiduContainerOwnerConnection{
		owner: "owner", provider: p, access: baiduContainerReadOnly,
	}}}
	if s.scheduledBaiduConnection("owner") != nil {
		t.Fatal("read-only owner was admitted to scheduling")
	}
	s.containerBaidu.current.access = baiduContainerSync
	if s.scheduledBaiduConnection("other") != nil || s.scheduledBaiduConnection("owner") != p {
		t.Fatal("schedule could not resolve only the original sync owner")
	}
	s.containerBaidu.detach("owner")
	if s.scheduledBaiduConnection("owner") != nil {
		t.Fatal("retired install remained schedulable")
	}
}
