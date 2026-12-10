//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dlnaservice"
)

// This acceptance uses private disposable mounts and a native Happy process.
// No shared filesystem is filled. Run only in an owned mount namespace.
func TestDLNALowSpaceNativeTwoMounts(t *testing.T) {
	if os.Getenv("HAPPY_DLNA_SPACE_WITNESS") != "1" {
		t.Skip("requires owned Linux user/mount namespace and native binary")
	}
	binary := os.Getenv("HAPPY_DLNA_WITNESS_BINARY")
	if binary == "" {
		t.Fatal("native Happy binary required")
	}
	root := t.TempDir()
	mkMount := func(name, options string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount("tmpfs", path, "tmpfs", unix.MS_NOEXEC|unix.MS_NODEV|unix.MS_NOSUID, options); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(path, 0); err != nil {
				t.Error(err)
			}
		})
		return path
	}
	dataMount := mkMount("app-data", "size=24m,mode=0700")
	// Enrolled user files require a durable filesystem; tmpfs is intentionally
	// rejected by the actual enrollment contract. Bind only our new directory.
	mediaParent := os.Getenv("HAPPY_DLNA_SPACE_WITNESS_MEDIA_PARENT")
	if !filepath.IsAbs(mediaParent) {
		t.Fatal("explicit durable test-media parent required")
	}
	source, err := os.MkdirTemp(mediaParent, "happy-dlna-space-witness-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(source); err != nil {
			t.Error(err)
		}
	})
	mediaMount := filepath.Join(root, "user-files")
	if err = os.Mkdir(mediaMount, 0700); err != nil {
		t.Fatal(err)
	}
	mounted := false
	bind := func(path string) {
		t.Helper()
		if mounted {
			t.Fatal("unexpected retained test mount")
		}
		if err := unix.Mount(path, mediaMount, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
		mounted = true
	}
	detach := func() {
		t.Helper()
		if !mounted {
			return
		}
		if err := unix.Unmount(mediaMount, unix.MNT_DETACH); err != nil {
			t.Fatal(err)
		}
		mounted = false
	}
	bind(source)
	t.Cleanup(detach)
	var stateDevice, mediaDevice unix.Stat_t
	if err := unix.Stat(dataMount, &stateDevice); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(mediaMount, &mediaDevice); err != nil {
		t.Fatal(err)
	}
	if stateDevice.Dev == mediaDevice.Dev {
		t.Fatal("fixture did not isolate the filesystems")
	}
	mediaAllocation := func() int64 {
		t.Helper()
		var occupied int64
		if err := filepath.WalkDir(mediaMount, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			occupied += info.Sys().(*syscall.Stat_t).Blocks * 512
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return occupied
	}
	free := func(path string) int64 {
		t.Helper()
		var stat unix.Statfs_t
		if err := unix.Statfs(path, &stat); err != nil {
			t.Fatal(err)
		}
		unit := stat.Frsize
		if unit == 0 {
			unit = stat.Bsize
		}
		return int64(stat.Bavail) * int64(unit)
	}
	data := filepath.Join(dataMount, "happy")
	f, restart := nativeDLNAPlayerFixtureAt(t, binary, true, data, mediaMount)
	mkdir, put := dlnaStockFolderOperations(t, f)
	folder := mkdir("root", "Owned pressure fixture")
	media := bytes.Repeat([]byte("synthetic media fixture bytes"), (3<<20)/29)
	item := put(folder, "owned.wav", media)
	pick := f.json(t, "/api/dlna/folder", map[string]string{"id": folder})
	var folderView core.DLNAFolderView
	if pick.status != 200 || json.Unmarshal(pick.body, &folderView) != nil || len(folderView.Items) != 1 || folderView.Items[0].ID != item.ID {
		t.Fatal("unexpected owned folder view", pick.status, string(pick.body))
	}
	address := func() string {
		t.Helper()
		listener, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	listener := address()
	draft := core.DLNADraft{Name: "owned-under-pressure", Selections: []core.DLNASelection{{FolderID: folder, FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256, Title: item.Name, MIME: "audio/wav"}},
		Config: dlnaservice.Config{DeviceID: "23456789-1234-1234-1234-123456789abc", FriendlyName: "Owned pressure fixture", HTTPListen: listener}}
	filler := filepath.Join(dataMount, "private-space-witness")
	if err := os.WriteFile(filler, make([]byte, 9<<20), 0600); err != nil {
		t.Fatal(err)
	}
	before, beforeMedia := free(dataMount), free(mediaMount)
	mediaBytes := mediaAllocation()
	if before < 8<<20 || before >= 16<<20 || beforeMedia < 12<<20 {
		t.Fatalf("invalid pressure setup state=%d media=%d", before, beforeMedia)
	}
	stateBefore, err := os.ReadFile(filepath.Join(data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	denied := f.json(t, "/api/dlna/preview", draft)
	if denied.status != http.StatusInsufficientStorage || string(denied.body) != `{"code":"dlna_state_space_low"}` {
		t.Fatalf("pressure decision %d %s", denied.status, denied.body)
	}
	stateAfter, err := os.ReadFile(filepath.Join(data, "state.json"))
	if err != nil || !bytes.Equal(stateBefore, stateAfter) || free(dataMount) != before || mediaAllocation() != mediaBytes {
		t.Fatal("denied preview changed state or consumed disk space", err)
	}
	assertClosed := func() {
		t.Helper()
		conn, e := net.DialTimeout("tcp", listener, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			t.Fatal("media listener appeared without confirmed start")
		}
	}
	assertClosed()
	f.login(t, "fixture-owner")
	rule := f.json(t, "/api/preview", core.Spec{Name: "unrelated-marker", Listen: address(), Target: address(), Enabled: false})
	var marker core.Plan
	if rule.status != 200 || json.Unmarshal(rule.body, &marker) != nil {
		t.Fatal("unrelated settings preview", rule.status, string(rule.body))
	}
	apply := f.json(t, "/api/execute", map[string]any{"planId": marker.ID, "key": "owned-pressure-marker", "confirm": true})
	if apply.status != 200 {
		t.Fatal("unrelated settings write", apply.status, string(apply.body))
	}
	if err := os.Truncate(filler, 6<<20); err != nil {
		t.Fatal(err)
	}
	if available := free(dataMount); available <= 16<<20 || available >= 20<<20 {
		t.Fatalf("state must have its reserve but not room for a second media copy: %d", available)
	}
	snapshotBytes := func() (app, mediaSpool int64) {
		t.Helper()
		// Observe the actual child's anonymous inode allocations directly,
		// without relying on disk usage shared by other cloud test processes.
		descriptors := fmt.Sprintf("/proc/%d/fd", f.nativePID())
		files, err := os.ReadDir(descriptors)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range files {
			fd := filepath.Join(descriptors, d.Name())
			info, err := os.Stat(fd)
			if err != nil || info.Size() != int64(len(media)) {
				continue
			}
			raw := info.Sys().(*syscall.Stat_t)
			if raw.Nlink != 0 {
				continue
			}
			switch uint64(raw.Dev) {
			case uint64(stateDevice.Dev):
				app += raw.Blocks * 512
			case uint64(mediaDevice.Dev):
				mediaSpool += raw.Blocks * 512
			}
		}
		return app, mediaSpool
	}
	denyBadMount := func() {
		t.Helper()
		oldApp := free(dataMount)
		r := f.json(t, "/api/dlna/preview", draft)
		if r.status != 503 || !strings.Contains(string(r.body), "files_storage_unavailable") && !strings.Contains(string(r.body), "dlna_media_space_unavailable") {
			t.Fatal("mounted spool did not fail closed", r.status, string(r.body))
		}
		if a, m := snapshotBytes(); a != 0 || m != 0 || free(dataMount) != oldApp {
			t.Fatal("bad mount allocated fallback media bytes", a, m)
		}
		assertClosed()
	}
	detach()
	denyBadMount()
	wrongMount, err := os.MkdirTemp(mediaParent, "happy-dlna-wrong-media-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(wrongMount)
	bind(wrongMount)
	denyBadMount()
	detach()
	bind(source)
	mountFlags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := unix.Mount("", mediaMount, "", mountFlags, ""); err != nil {
		t.Fatal(err)
	}
	denyBadMount()
	detach()
	bind(source)
	prepare := func() core.DLNAReview {
		t.Helper()
		var review core.DLNAReview
		r := f.json(t, "/api/dlna/preview", draft)
		if r.status != 200 || json.Unmarshal(r.body, &review) != nil || len(review.Resources) != 1 || review.Resources[0].ID != item.ID {
			t.Fatal("guarded preview after space restored", r.status, string(r.body))
		}
		return review
	}
	available := free(dataMount)
	review := prepare()
	appCharge, charge := snapshotBytes()
	if appCharge != 0 || charge < int64(len(media)) || free(dataMount) != available || mediaAllocation() != mediaBytes {
		t.Fatalf("copy not anonymous or charged wrong volume: state=%d owned-spool=%d named-source-delta=%d", appCharge, charge, mediaAllocation()-mediaBytes)
	}
	assertClosed()
	if r := f.json(t, "/api/dlna/cancel", map[string]string{"planId": review.ID}); r.status != 200 || free(dataMount) != available {
		t.Fatal("cancel did not reclaim exact space", r.status, available-free(dataMount))
	}
	if a, m := snapshotBytes(); a != 0 || m != 0 {
		t.Fatal("cancel left deleted inode data", a, m)
	}
	review = prepare()
	detach()
	bind(source) // same bytes, inode and device, but not the confirmed mount generation
	stale := f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "stale-mount-fixture", "confirm": true})
	var staleJob core.Job
	if stale.status != 200 || json.Unmarshal(stale.body, &staleJob) != nil || staleJob.Status != "failed" || staleJob.Code != "dlna_folder_changed" {
		t.Fatal("stale mount review did not retire cleanly", stale.status, string(stale.body))
	}
	assertClosed()
	if a, m := snapshotBytes(); a != 0 || m != 0 {
		t.Fatal("stale review left deleted inode data", a, m)
	}
	review = prepare()
	execute := func(review core.DLNAReview, key string) {
		t.Helper()
		r := f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": key, "confirm": true})
		if r.status != 200 {
			t.Fatal("exact confirmed execution", r.status, string(r.body))
		}
	}
	execute(review, "start-pressure-fixture")
	status := dlnaHTTPStatus(t, f, draft.Name, "listening")
	detach() // approved immutable bytes remain live until a separately approved Stop
	c := http.Client{Timeout: 2 * time.Second}
	response, e := c.Get("http://" + listener + "/media/" + item.ID)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || response.StatusCode != 200 || !bytes.Equal(raw, media) {
		t.Fatal("approved media mismatch", response.StatusCode, e)
	}
	var stop core.DLNAReview
	if r := f.json(t, "/api/dlna/stop-preview", map[string]any{"name": draft.Name, "version": status.Version}); r.status != 200 || json.Unmarshal(r.body, &stop) != nil {
		t.Fatal("stop preview", r.status, string(r.body))
	}
	execute(stop, "stop-pressure-fixture")
	stopped := dlnaHTTPStatus(t, f, draft.Name, "stopped")
	assertClosed()
	if a, m := snapshotBytes(); a != 0 || m != 0 {
		t.Fatal("stop left deleted inode data", a, m)
	}
	bind(source)
	if free(dataMount) < available-(128<<10) || mediaAllocation() != mediaBytes {
		t.Fatal("stop did not reclaim media footprint while keeping durable metadata")
	}
	draft.Version = stopped.Version
	execute(prepare(), "restart-pressure-fixture")
	dlnaHTTPStatus(t, f, draft.Name, "listening")
	restart()
	dlnaHTTPStatus(t, f, draft.Name, "restart_locked")
	assertClosed()
	if a, m := snapshotBytes(); a != 0 || m != 0 {
		t.Fatal("restart left deleted inode data", a, m)
	}
	state := f.call(t, "GET", "/api/state", nil, "")
	if state.status != 200 || !bytes.Contains(state.body, []byte("unrelated-marker")) || free(dataMount) < available-(128<<10) {
		t.Fatal("reopen lost management settings or retained obsolete snapshot", state.status)
	}
	original := f.json(t, "/api/files/folders/download", map[string]any{"parent": folder, "fileId": item.ID, "revision": item.Revision, "sha256": item.SHA256})
	if original.status != 200 || !bytes.Equal(original.body, media) || mediaAllocation() != mediaBytes {
		t.Fatal("the original media or named directory blocks changed", original.status)
	}
	t.Logf("private state free at refusal=%d and owned file disk free=%d; rejected without bytes/listener, exact anonymous copy charged=%d bytes only on user-files mount, cancel/stale/stop/restart reclaimed it; detached, wrong and read-only mounts refused without fallback", before, beforeMedia, charge)
}
