//go:build linux

package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dlnaservice"
	fb "happy.local/happy/internal/filebrowser"
)

func TestDLNAMountedLargerMediaRealBrowserAndSeek(t *testing.T) {
	mountedLargerMediaRealBrowserAndSeek(t, false)
}

func TestDLNAExactMembersRealBrowserAndSeek(t *testing.T) {
	mountedLargerMediaRealBrowserAndSeek(t, true)
}

func mountedLargerMediaRealBrowserAndSeek(t *testing.T, exactMembers bool) {
	t.Helper()
	if os.Getenv("HAPPY_MOUNTED_MEDIA_WITNESS") != "1" {
		t.Skip("requires exact native Happy, Chromium and owned Linux user/mount namespace")
	}
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if !filepath.IsAbs(value) {
			t.Fatalf("missing absolute %s", name)
		}
		return value
	}
	happy, mediaParent := required("HAPPY_DLNA_WITNESS_BINARY"), required("HAPPY_DLNA_SPACE_WITNESS_MEDIA_PARENT")
	node, driver := required("HAPPY_MEDIA_NODE"), required("HAPPY_MEDIA_PLAYWRIGHT")
	chromium := required("HAPPY_MEDIA_CHROMIUM")
	root := t.TempDir()
	appMount, mediaMount := filepath.Join(root, "app"), filepath.Join(root, "media")
	for _, p := range []string{appMount, mediaMount} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mount("tmpfs", appMount, "tmpfs", unix.MS_NOEXEC|unix.MS_NODEV|unix.MS_NOSUID, "size=24m,mode=0700"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(appMount, unix.MNT_DETACH) })
	source, err := os.MkdirTemp(mediaParent, "happy-mounted-browser-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(source) })
	if err = unix.Mount(source, mediaMount, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mediaMount, unix.MNT_DETACH) })
	var appDev, mediaDev unix.Stat_t
	if unix.Stat(appMount, &appDev) != nil || unix.Stat(mediaMount, &mediaDev) != nil || appDev.Dev == mediaDev.Dev {
		t.Fatal("fixture needs separate app and media devices")
	}
	data := filepath.Join(appMount, "happy")
	var beforeRestart []func(int)
	if os.Getenv("HAPPY_MOUNTED_MEDIA_COLD") == "1" {
		helper := required("HAPPY_COLD_MOUNTED_VERIFIER")
		beforeRestart = append(beforeRestart, func(pid int) {
			staged := nativeColdMountedMediaStage(t, root, data, mediaMount, helper, pid)
			// Allocate only the fresh empty directory while the original inode
			// still exists, then release the old disposable payload before copy.
			restored, err := os.MkdirTemp(mediaParent, "happy-cold-restored-mount-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = unix.Unmount(mediaMount, unix.MNT_DETACH)
				_ = os.RemoveAll(restored)
			})
			if err := unix.Unmount(mediaMount, unix.MNT_DETACH); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(source); err != nil {
				t.Fatal(err)
			}
			if err = copyNativeColdStage(filepath.Join(staged, "media"), restored); err != nil {
				t.Fatal(err)
			}
			if err = unix.Mount(restored, mediaMount, "", unix.MS_BIND, ""); err != nil {
				t.Fatal(err)
			}
			if err = unix.Unmount(appMount, unix.MNT_DETACH); err != nil {
				t.Fatal(err)
			}
			if err = unix.Mount("tmpfs", appMount, "tmpfs", unix.MS_NOEXEC|unix.MS_NODEV|unix.MS_NOSUID, "size=24m,mode=0700"); err != nil {
				t.Fatal(err)
			}
			if err = os.Mkdir(data, 0700); err != nil {
				t.Fatal(err)
			}
			if err = copyNativeColdStage(filepath.Join(staged, "app"), data); err != nil {
				t.Fatal(err)
			}
			if err = os.RemoveAll(staged); err != nil {
				t.Fatal(err)
			}
			var newApp, newMedia unix.Stat_t
			if unix.Stat(appMount, &newApp) != nil || unix.Stat(mediaMount, &newMedia) != nil ||
				newApp.Dev == appDev.Dev || newApp.Dev == newMedia.Dev || (newMedia.Dev == mediaDev.Dev && newMedia.Ino == mediaDev.Ino) {
				t.Fatal("restored root was not a fresh independent app/files mount")
			}
			t.Log("verified pair captured from stopped native process; mismatched owner generation left no staged state; restarted only fresh mounts")
		})
	}
	f, restart := nativeDLNAPlayerFixtureWithProfile(t, happy, true, data, mediaMount, true, beforeRestart...)
	mkdir, put := dlnaStockFolderOperations(t, f)
	const title, name = "Owned mounted media", "larger-than-normal.wav"
	folder := mkdir("root", title)
	payload := append(dlnaCapacityWAV(), []byte{2, 3, 4, 5}...)
	binary.LittleEndian.PutUint32(payload[4:], uint32(len(payload)-8))
	binary.LittleEndian.PutUint32(payload[40:], uint32(len(payload)-44))
	digest := sha256.Sum256(payload)
	selected := filepath.Join(root, name)
	if int64(len(payload)) != fb.MaxFolderUploadBytes+4 || os.WriteFile(selected, payload, 0600) != nil {
		t.Fatal("could not prepare exact larger browser witness")
	}
	tlsInput, err := os.ReadFile(filepath.Join(data, "tls.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		CertificatePEM string `json:"certificatePEM"`
	}
	if json.Unmarshal(tlsInput, &config) != nil {
		t.Fatal("invalid fixture TLS")
	}
	clear(tlsInput)
	block, _ := pem.Decode([]byte(config.CertificatePEM))
	if block == nil {
		t.Fatal("missing TLS leaf")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	script, err := filepath.Abs("../../scripts/test-mounted-media-browser.mjs")
	if err != nil {
		t.Fatal(err)
	}
	runBrowser := func(readOnly bool, share any) []byte {
		t.Helper()
		settings, err := json.Marshal(map[string]any{"origin": f.origin(), "password": "synthetic enrolled server fixture",
			"pin": base64.StdEncoding.EncodeToString(spki[:]), "folder": title, "name": name, "source": selected,
			"sha256": hex.EncodeToString(digest[:]), "driver": driver, "browser": chromium, "readOnly": readOnly, "share": share})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), node, script)
		cmd.Stdin = bytes.NewReader(settings)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("real browser failed: %v\n%s", err, stderr.String())
		}
		return out
	}
	var item fb.Item
	if err := json.Unmarshal(runBrowser(false, nil), &item); err != nil || item.Name != name || item.Bytes != int64(len(payload)) || item.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("browser item mismatch: %+v %v", item, err)
	}
	if entries, e := os.ReadDir(filepath.Join(source, "private-files-v1")); e != nil || len(entries) != 2 {
		t.Fatal("durable mount does not contain only catalog and committed asset", e)
	}
	if _, err := os.Lstat(filepath.Join(data, "private-folders-v1")); !os.IsNotExist(err) {
		t.Fatal("intake spilled onto application disk")
	}
	restart()
	var retained struct {
		Retained bool `json:"retained"`
	}
	if err := json.Unmarshal(runBrowser(true, nil), &retained); err != nil || !retained.Retained {
		t.Fatalf("browser did not reopen exact item: %v", err)
	}
	var others []fb.Item
	if exactMembers {
		for i := range 16 {
			// Genuine short PCM WAV, independent of the selected longer payload.
			short := append([]byte(nil), payload[:1024]...)
			binary.LittleEndian.PutUint32(short[4:], uint32(len(short)-8))
			binary.LittleEndian.PutUint32(short[40:], uint32(len(short)-44))
			others = append(others, put(folder, fmt.Sprintf("unselected-%02d.wav", i), short))
		}
	}
	result := f.json(t, "/api/dlna/folder", map[string]string{"id": folder})
	var view core.DLNAFolderView
	if result.status != 200 || json.Unmarshal(result.body, &view) != nil || view.MountedMedia != "mounted-media-v1" || len(view.Items) != 1+len(others) || !slices.Contains(view.Items, item) || view.OverLimit != exactMembers {
		t.Fatal("native DLNA catalog didn't retain exact larger item", result.status, string(result.body))
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	draft := core.DLNADraft{Name: "reviewed-larger-media", Selections: []core.DLNASelection{{FolderID: folder, FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256, Title: item.Name, MIME: "audio/wav"}},
		Config: dlnaservice.Config{DeviceID: "23456789-1234-1234-1234-123456789abc", FriendlyName: "Owned larger media witness", HTTPListen: address}}
	if exactMembers {
		scope := core.DLNAFolderScope{Mode: core.DLNAExactMembersMode, FolderID: folder, FolderRevision: view.Current.Revision}
		witness := func(operation string) {
			t.Helper()
			out := runBrowser(true, map[string]any{"operation": operation, "scope": scope,
				"listen": address, "shareName": draft.Name, "item": item, "siblingId": others[0].ID})
			var result struct {
				Operation string `json:"operation"`
			}
			if err := json.Unmarshal(out, &result); err != nil || result.Operation != operation {
				t.Fatal("native browser review/confirm witness missing", err)
			}
		}
		witness("dlna.start")
		dlnaHTTPStatus(t, f, draft.Name, "listening")
		client := http.Client{Timeout: 2 * time.Second}
		base := "http://" + address
		checkDLNAFFmpegPlayback(t, dlnaCapacityCatalogURL(t, &client, base, item.ID, item.Bytes), payload)
		for _, sibling := range others {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/media/"+sibling.ID, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Range", "bytes=0-43")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("unselected sibling served by explicit share: HTTP %d", resp.StatusCode)
			}
		}
		witness("dlna.stop")
		dlnaHTTPStatus(t, f, draft.Name, "stopped")
		return
	}
	run := func(path string, input any) core.DLNAReview {
		t.Helper()
		r := f.json(t, path, input)
		var reviewed core.DLNAReview
		if r.status != 200 || json.Unmarshal(r.body, &reviewed) != nil || reviewed.ID == "" {
			t.Fatal("native DLNA review", r.status, string(r.body))
		}
		return reviewed
	}
	execute := func(review core.DLNAReview, key string) {
		t.Helper()
		r := f.json(t, "/api/dlna/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": key, "confirm": true})
		if r.status != 200 {
			t.Fatal("native DLNA execution", r.status, string(r.body))
		}
	}
	execute(run("/api/dlna/preview", draft), "owned-mounted-browser-start")
	status := dlnaHTTPStatus(t, f, draft.Name, "listening")
	client := http.Client{Timeout: 2 * time.Second}
	checkDLNAFFmpegPlayback(t, dlnaCapacityCatalogURL(t, &client, "http://"+address, item.ID, item.Bytes), payload)
	execute(run("/api/dlna/stop-preview", map[string]any{"name": draft.Name, "version": status.Version}), "owned-mounted-browser-stop")
	dlnaHTTPStatus(t, f, draft.Name, "stopped")
}

func nativeColdMountedMediaStage(t *testing.T, root, data, media, verifier string, pid int) string {
	t.Helper()
	executable, err := os.Open(verifier)
	if err != nil {
		t.Fatal("native cold catalog verifier unavailable", err)
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(executable, (128<<20)+1))
	closeErr := executable.Close()
	if err != nil || closeErr != nil || size <= 0 || size > 128<<20 {
		t.Fatal("native cold catalog verifier unreadable", err, closeErr)
	}
	script, err := filepath.Abs("../../scripts/test-mounted-media-cold-native.py")
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{"root": root, "state": data, "media": media, "verifier": verifier,
		"verifierSHA256": hex.EncodeToString(hash.Sum(nil)), "pid": pid})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "python3", script)
	cmd.Stdin = bytes.NewReader(config)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("native cold pair failed: %v %s", err, stderr.String())
	}
	var result struct {
		Staged            string `json:"staged"`
		MispairedRejected bool   `json:"mispairedRejected"`
	}
	if err = json.Unmarshal(out, &result); err != nil || !result.MispairedRejected ||
		filepath.Dir(result.Staged) != filepath.Join(root, "cold-restore") {
		t.Fatalf("cold stage unexpectedly incomplete: %v", err)
	}
	return result.Staged
}

func copyNativeColdStage(source, destination string) error {
	var directories []string
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, visitErr error) error {
		if visitErr != nil {
			return visitErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			if rel != "." {
				if err := os.Mkdir(target, 0700); err != nil {
					return err
				}
			}
			directories = append(directories, target)
			return nil
		}
		if !entry.Type().IsRegular() {
			return fs.ErrInvalid
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		defer input.Close()
		output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if _, err = io.Copy(output, input); err == nil {
			err = output.Sync()
		}
		closeErr := output.Close()
		if err != nil {
			return err
		}
		return closeErr
	})
	if err != nil {
		return err
	}
	for i := len(directories) - 1; i >= 0; i-- {
		parent, err := os.Open(directories[i])
		if err != nil {
			return err
		}
		err = parent.Sync()
		closeErr := parent.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
