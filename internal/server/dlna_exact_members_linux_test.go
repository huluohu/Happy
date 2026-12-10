//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dlnaservice"
	fb "happy.local/happy/internal/filebrowser"
)

func TestDLNAExactMembersRejectsPlainHTTPBeforeAnyFolderRead(t *testing.T) {
	f := fileManagementServer(t, nil)
	id := "d-" + strings.Repeat("a", 32)
	draft := core.DLNADraft{Name: "owned",
		Selections: []core.DLNASelection{{FolderID: id, FileID: "f-" + strings.Repeat("b", 32), Revision: 1,
			SHA256: strings.Repeat("c", 64), Title: "test.wav", MIME: "audio/wav"}},
		FolderScope: &core.DLNAFolderScope{Mode: core.DLNAExactMembersMode, FolderID: id, FolderRevision: 1}}
	got := f.json(t, "/api/dlna/preview", draft)
	if got.status != http.StatusForbidden || string(got.body) != `{"code":"tls_required"}` {
		t.Fatalf("explicit mounted request reached plain management: %d %s", got.status, got.body)
	}
}

func TestDLNAExactMembersNativeHTTPSMountedBoundedRoster(t *testing.T) {
	if os.Getenv("HAPPY_MOUNTED_MEDIA_WITNESS") != "1" {
		t.Skip("requires an owned isolated native process and separate files mount")
	}
	binary, parent := os.Getenv("HAPPY_DLNA_WITNESS_BINARY"), os.Getenv("HAPPY_DLNA_SPACE_WITNESS_MEDIA_PARENT")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(parent) {
		t.Fatal("exact fixture runtime and storage parent must be absolute")
	}
	root := t.TempDir()
	app, media := filepath.Join(root, "app"), filepath.Join(root, "media")
	for _, path := range []string{app, media} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mount("tmpfs", app, "tmpfs", unix.MS_NOEXEC|unix.MS_NODEV|unix.MS_NOSUID, "size=24m,mode=0700"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(app, unix.MNT_DETACH) })
	source, err := os.MkdirTemp(parent, "happy-dlna-member-http-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(source) })
	if err = unix.Mount(source, media, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(media, unix.MNT_DETACH) })
	data := filepath.Join(app, "happy")
	f, _ := nativeDLNAPlayerFixtureWithProfile(t, binary, true, data, media, true)
	mkdir, put := dlnaStockFolderOperations(t, f)
	folder := mkdir("root", "Owned 17-track album")
	var pick fb.Item
	for i := range 17 {
		item := put(folder, fmt.Sprintf("owned-%02d.wav", i), []byte(fmt.Sprintf("exact owned WAV fixture %02d", i)))
		if i == 3 {
			pick = item
		}
	}
	view := func(count int) core.DLNAFolderView {
		t.Helper()
		var v core.DLNAFolderView
		r := f.json(t, "/api/dlna/folder", map[string]string{"id": folder})
		if r.status != 200 || json.Unmarshal(r.body, &v) != nil || len(v.Items) != count || !v.OverLimit ||
			v.MountedMedia != fb.MountedFolderMediaProfile || v.Current.ID != folder {
			t.Fatalf("expected exact over-limit mounted source: %d %s", r.status, r.body)
		}
		return v
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	draft := core.DLNADraft{Name: "owned-exact-member",
		Selections: []core.DLNASelection{{FolderID: folder, FileID: pick.ID, Revision: pick.Revision, SHA256: pick.SHA256, Title: pick.Name, MIME: "audio/wav"}},
		Config:     dlnaservice.Config{DeviceID: "23456789-1234-1234-1234-123456789abc", FriendlyName: "Exact mounted member", HTTPListen: address}}
	v := view(17)
	if r := f.json(t, "/api/dlna/preview", draft); r.status != 409 || string(r.body) != `{"code":"dlna_folder_changed"}` {
		t.Fatalf("legacy whole-folder route accepted a partial roster: %d %s", r.status, r.body)
	}
	draft.FolderScope = &core.DLNAFolderScope{Mode: core.DLNAExactMembersMode, FolderID: folder, FolderRevision: v.Current.Revision}
	preview := func() core.DLNAReview {
		t.Helper()
		var plan core.DLNAReview
		r := f.json(t, "/api/dlna/preview", draft)
		if r.status != 200 || json.Unmarshal(r.body, &plan) != nil || plan.FolderScope == nil ||
			*plan.FolderScope != *draft.FolderScope || len(plan.Resources) != 1 || plan.Resources[0].ID != pick.ID || plan.Resources[0].Size != pick.Bytes {
			t.Fatalf("exact reviewed response: %d %s", r.status, r.body)
		}
		return plan
	}
	execute := func(plan core.DLNAReview, key string) core.Job {
		t.Helper()
		var job core.Job
		r := f.json(t, "/api/dlna/execute", map[string]any{"planId": plan.ID, "digest": plan.Digest, "key": key, "confirm": true})
		if r.status != 200 || json.Unmarshal(r.body, &job) != nil {
			t.Fatalf("exact reviewed receipt: %d %s", r.status, r.body)
		}
		return job
	}
	old := preview()
	put(folder, "unselected-late.wav", []byte("unselected fixture"))
	if job := execute(old, "exact-mounted-stale"); job.Status != "failed" || job.Code != "dlna_folder_changed" {
		t.Fatalf("folder revision advanced after review: %+v", job)
	}
	v = view(18)
	draft.FolderScope.FolderRevision = v.Current.Revision
	execute(preview(), "exact-mounted-start")
	status := dlnaHTTPStatus(t, f, draft.Name, "listening")
	if len(status.Services) != 1 || status.Services[0].FolderScope == nil || *status.Services[0].FolderScope != *draft.FolderScope {
		t.Fatal("active service did not retain its exact mounted scope")
	}
	client := http.Client{Timeout: 2 * time.Second}
	_ = dlnaCapacityCatalogURL(t, &client, "http://"+address, pick.ID, pick.Bytes)
	var stop core.DLNAReview
	r := f.json(t, "/api/dlna/stop-preview", map[string]any{"name": draft.Name, "version": status.Version})
	if r.status != 200 || json.Unmarshal(r.body, &stop) != nil || stop.FolderScope == nil || *stop.FolderScope != *draft.FolderScope {
		t.Fatalf("safe Stop lost the exact mounted scope: %d %s", r.status, r.body)
	}
	execute(stop, "exact-mounted-stop")
	dlnaHTTPStatus(t, f, draft.Name, "stopped")
	if _, e := os.Lstat(filepath.Join(data, "private-folders-v1")); !os.IsNotExist(e) {
		t.Fatal("exact mounted review fell back to application files storage")
	}
}
