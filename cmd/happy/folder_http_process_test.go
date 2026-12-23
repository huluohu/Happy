package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func TestNativeEnrolledFoldersHTTPRestart(t *testing.T) {
	testNativeEnrolledFoldersHTTPRestart(t, func(t *testing.T, dir, input string) {
		t.Helper()
		local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		if err = local.EnrollOwnedFolders(t.Context(), input, func(core.LocalFolderEnrollmentPlan) bool { return true }); err != nil {
			t.Fatal(err)
		}
	})
}

type folderRestartStorageFixture struct {
	path   string
	change func(*testing.T, string)
}

func testNativeEnrolledFoldersHTTPRestart(t *testing.T, provision func(*testing.T, string, string), fixture ...folderRestartStorageFixture) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned folders fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "state.json")
	local, e := core.OpenLocalIdentity(path, policy)
	if e != nil {
		t.Fatal(e)
	}
	const pass = "synthetic native browser folder fixture"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned folders fixture"}, pass)
	if e == nil {
		_, e = local.Execute(plan.ID, true)
	}
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "owner-input.json")
	ownerInput, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
	if e = os.WriteFile(input, ownerInput, 0600); e != nil {
		t.Fatal(e)
	}
	provision(t, dir, input)
	if e = os.Remove(input); e != nil {
		t.Fatal(e)
	}

	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://localhost:" + port
	tlsPath, caPath, pool := nativeManagementTLSFixture(t, dir)
	largeWitness := os.Getenv("HAPPY_FOLDER_LARGE_WITNESS") == "1"
	resumeMaxWitness := os.Getenv("HAPPY_FOLDER_RESUME_MAX_WITNESS") == "1"
	processTimeout, clientTimeout, scriptTimeout := 35*time.Second, 4*time.Second, 10*time.Second
	if largeWitness || resumeMaxWitness {
		processTimeout, clientTimeout, scriptTimeout = 90*time.Second, 18*time.Second, 45*time.Second
	}
	start := func(abrupt bool) (*http.Client, func()) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), processTimeout)
		args := []string{"--data=" + dir, "--listen=" + bind, "--management-origin=" + origin, "--management-tls-input=" + tlsPath}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		if actual := os.Getenv("HAPPY_FOLDER_WITNESS_BINARY"); actual != "" {
			cmd = exec.CommandContext(ctx, actual, args...)
		}
		log := new(bytes.Buffer)
		cmd.Stdout = log
		cmd.Stderr = log
		if e := cmd.Start(); e != nil {
			cancel()
			t.Fatal(e)
		}
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			if abrupt {
				if e := cmd.Process.Kill(); e != nil {
					t.Errorf("kill running Happy process: %v", e)
				}
			} else {
				_ = cmd.Process.Signal(os.Interrupt)
			}
			select {
			case e := <-wait:
				var exit *exec.ExitError
				if abrupt {
					if !errors.As(e, &exit) {
						t.Errorf("expected abrupt termination: %v %s", e, log.String())
					}
				} else if e != nil {
					t.Errorf("native stop: %v %s", e, log.String())
				}
			case <-time.After(4 * time.Second):
				cancel()
				<-wait
				t.Error("stop timeout")
			}
			cancel()
		}
		t.Cleanup(stop)
		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost"},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
			}}
		t.Cleanup(tr.CloseIdleConnections)
		client := &http.Client{Transport: tr, Jar: jar, Timeout: clientTimeout}
		for until := time.Now().Add(7 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			res, err := client.Get(origin + "/api/auth/mode")
			if err == nil {
				res.Body.Close()
				if res.StatusCode == 200 {
					return client, stop
				}
			}
		}
		stop()
		t.Fatal("HTTPS startup unavailable")
		return nil, nil
	}
	const list = "/api/files/folders?parent="
	const create = "/api/files/folders/create"
	stamps := map[*http.Client]string{}
	call := func(c *http.Client, method, path string, body []byte, status int, overrides ...map[string]string) []byte {
		t.Helper()
		r, e := http.NewRequest(method, origin+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Origin", origin)
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
			if len(body) > 1<<20 {
				r.Header.Set("Expect", "100-continue")
			}
		}
		if stamp := stamps[c]; stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		for _, headers := range overrides {
			for name, value := range headers {
				if value == "" {
					r.Header.Del(name)
				} else {
					r.Header.Set(name, value)
				}
			}
		}
		res, e := c.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		limit := int64(1 << 20)
		if path == "/api/files/folders/download" && status == http.StatusOK {
			limit = 16*1024*1024 + 1
		}
		out, e := io.ReadAll(io.LimitReader(res.Body, limit))
		if e != nil || res.StatusCode != status {
			t.Fatalf("%s %s: got %d want %d (%s), %v", method, path, res.StatusCode, status, out, e)
		}
		return out
	}
	login := func(c *http.Client) {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
		call(c, "POST", "/api/login", raw, 200)
		var me struct{ Session struct{ Stamp string } }
		if json.Unmarshal(call(c, "GET", "/api/account/me", nil, 200), &me) != nil || me.Session.Stamp == "" {
			t.Fatal("no stamp")
		}
		stamps[c] = me.Session.Stamp
	}
	view := func(c *http.Client, p string) fb.FolderListing {
		t.Helper()
		var v fb.FolderListing
		if e := json.Unmarshal(call(c, "GET", list+p, nil, 200), &v); e != nil || v.Current.ID != p {
			t.Fatalf("folder view %+v %v", v, e)
		}
		return v
	}
	mkdir := func(c *http.Client, v fb.FolderListing, n string) fb.FolderRecord {
		t.Helper()
		var out fb.FolderRecord
		body, _ := json.Marshal(fb.FolderCreateRequest{Parent: v.Current.ID, ParentRevision: v.Current.Revision, Name: n, Version: v.Version, Generation: v.Generation})
		if e := json.Unmarshal(call(c, "POST", create, body, 201), &out); e != nil || out.Parent != v.Current.ID || out.Name != n {
			t.Fatalf("created %+v %v", out, e)
		}
		call(c, "POST", create, body, 409)
		return out
	}
	jsonCall := func(c *http.Client, path string, v any, status int) []byte {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return call(c, "POST", path, raw, status)
	}
	decode := func(raw []byte, v any) {
		t.Helper()
		if e := json.Unmarshal(raw, v); e != nil {
			t.Fatal(e)
		}
	}
	publishFlat := func(c *http.Client, name string, body []byte, key string) fb.Item {
		t.Helper()
		var stage fb.Stage
		decode(jsonCall(c, "/api/files/stages", fb.ReserveRequest{Name: name, Bytes: int64(len(body))}, 201), &stage)
		call(c, "POST", "/api/files/stages/body", body, 200, map[string]string{"Content-Type": "application/octet-stream", "X-Happy-File-Stage": stage.ID})
		var snap fb.Snapshot
		decode(call(c, "GET", "/api/files", nil, 200), &snap)
		var p fb.Plan
		decode(jsonCall(c, "/api/files/preview", fb.Mutation{Operation: "publish", Version: snap.Version, StageID: stage.ID}, 200), &p)
		var r fb.Receipt
		decode(jsonCall(c, "/api/files/execute", fb.ExecuteRequest{PlanID: p.ID, Key: "k-" + strings.Repeat(key, 32)}, 200), &r)
		if r.Status != "committed" {
			t.Fatal("legacy publish did not commit")
		}
		return r.After
	}
	checkFlat := func(c *http.Client, item fb.Item, want []byte) {
		t.Helper()
		r := fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}
		if raw := jsonCall(c, "/api/files/download", r, 200); !bytes.Equal(raw, want) || hashFolderFixture(raw) != item.SHA256 {
			t.Fatal("existing flat file bytes changed")
		}
	}
	first, stop := start(false)
	call(first, "GET", list+"root", nil, 401)
	login(first)
	call(first, "GET", list+"root", nil, 401, map[string]string{"X-Happy-Session": ""})
	call(first, "GET", list+"root&parent=root", nil, 400)
	call(first, "POST", create, []byte("{}"), 403, map[string]string{"Origin": "https://other.invalid"})
	call(first, "POST", create, []byte(`{"parent":"root","name":"A","name":"B","generation":1,"version":1,"parentRevision":1}`), 400)
	var initPlan fb.InitPlan
	decode(jsonCall(first, "/api/files/initialize/preview", fb.InitializeRequest{Version: 0}, 200), &initPlan)
	var job core.Job
	decode(jsonCall(first, "/api/files/initialize/execute", fb.InitExecuteRequest{PlanID: initPlan.ID, Key: "k-" + strings.Repeat("e", 32)}, 200), &job)
	if job.Status != "succeeded" {
		t.Fatal("legacy initializer failed", job.Status)
	}
	firstBytes, secondBytes := []byte{0, 31, 128, 255}, []byte{0xff, 2, 0, 0x81, 12}
	old1 := publishFlat(first, "old-1.bin", firstBytes, "a")
	old2 := publishFlat(first, "old-2.bin", secondBytes, "b")
	flatIndex := filepath.Join(dir, "private-files-v1", "index.json")
	before, e := os.ReadFile(flatIndex)
	if e != nil {
		t.Fatal(e)
	}
	root := view(first, "root")
	project := mkdir(first, root, "Projects")
	child := mkdir(first, view(first, project.ID), "Invoices")
	const move = "/api/files/folders/move"
	from := mkdir(first, view(first, "root"), "Pending")
	to := mkdir(first, view(first, "root"), "Archive")
	folder := mkdir(first, view(first, from.ID), "合同归档")
	nested := mkdir(first, view(first, folder.ID), "2026")
	src, dst, branch := view(first, from.ID), view(first, to.ID), view(first, folder.ID)
	moveBody, _ := json.Marshal(map[string]any{
		"from": from.ID, "to": to.ID, "folder": folder.ID,
		"fromRevision": src.Current.Revision, "toRevision": dst.Current.Revision,
		"folderRevision": branch.Current.Revision, "version": branch.Version, "generation": branch.Generation,
	})
	call(first, "POST", move, moveBody, 403, map[string]string{"Origin": "https://other.invalid"})
	call(first, "POST", move, moveBody, 401, map[string]string{"X-Happy-Session": ""})
	call(first, "POST", move, append([]byte(`{"version":1,`), moveBody[1:]...), 400)
	const upload = "/api/files/folders/upload"
	const items = "/api/files/folders/items?parent="
	const download = "/api/files/folders/download"
	payload := []byte{0, 255, 0x81, 5, 98, 0}
	if largeWitness {
		payload = bytes.Repeat([]byte{0, 255, 0x81, 5}, (16*1024*1024)/4)
	}
	metadata, _ := json.Marshal(map[string]any{"parent": folder.ID, "name": "扫描.bin", "parentRevision": branch.Current.Revision, "version": branch.Version, "generation": branch.Generation})
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-Happy-Folder-Upload": base64.RawURLEncoding.EncodeToString(metadata)}
	call(first, "POST", upload, payload, 403, map[string]string{"Origin": "https://other.invalid"})
	if largeWitness {
		// Start an authenticated private upload, wait until the server requests
		// the body, then drop the connection after sending just a prefix.
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", bind,
			&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		endpoint, _ := url.Parse(origin)
		cookieReq, _ := http.NewRequest("POST", origin+upload, nil)
		for _, cookie := range first.Jar.Cookies(endpoint) {
			cookieReq.AddCookie(cookie)
		}
		if _, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\nX-Happy-Session: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-Folder-Upload: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
			upload, endpoint.Host, origin, cookieReq.Header.Get("Cookie"), stamps[first], headers["X-Happy-Folder-Upload"], len(payload)); err != nil {
			t.Fatal(err)
		}
		ack, err := http.ReadResponse(bufio.NewReader(conn), cookieReq)
		if err != nil || ack.StatusCode != http.StatusContinue {
			t.Fatalf("upload was not admitted: %+v %v", ack, err)
		}
		if _, err = conn.Write(payload[:64*1024]); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		// Try only a read while the aborted writer is releasing its lease.
		for deadline := time.Now().Add(4 * time.Second); ; {
			req, _ := http.NewRequest("GET", origin+list+folder.ID, nil)
			req.Header.Set("X-Happy-Session", stamps[first])
			res, reqErr := first.Do(req)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			var after fb.FolderListing
			decodeErr := json.NewDecoder(res.Body).Decode(&after)
			res.Body.Close()
			if res.StatusCode == 200 {
				if decodeErr != nil || len(after.Items) != 0 || after.Generation <= branch.Generation {
					t.Fatalf("interrupted upload did not clean its stage: %+v %v", after, decodeErr)
				}
				branch = after
				break
			}
			if res.StatusCode != http.StatusTooManyRequests || time.Now().After(deadline) {
				t.Fatalf("interrupted upload did not release its lease: %d", res.StatusCode)
			}
			time.Sleep(15 * time.Millisecond)
		}
		metadata, _ = json.Marshal(map[string]any{"parent": folder.ID, "name": "扫描.bin", "parentRevision": branch.Current.Revision, "version": branch.Version, "generation": branch.Generation})
		headers["X-Happy-Folder-Upload"] = base64.RawURLEncoding.EncodeToString(metadata)
		t.Log("HTTPS interrupted upload released its stage without publishing a partial file")
		call(first, "POST", upload, append(bytes.Clone(payload), 0), 413, headers)
	}
	var placed fb.Item
	decode(call(first, "POST", upload, payload, 201, headers), &placed)
	if placed.Name != "扫描.bin" || placed.Bytes != int64(len(payload)) || placed.SHA256 != hashFolderFixture(payload) {
		t.Fatalf("placed %+v", placed)
	}
	call(first, "POST", upload, payload, 409, headers)
	call(first, "POST", move, moveBody, 409)
	src, dst, branch = view(first, from.ID), view(first, to.ID), view(first, folder.ID)
	moveBody, _ = json.Marshal(map[string]any{
		"from": from.ID, "to": to.ID, "folder": folder.ID,
		"fromRevision": src.Current.Revision, "toRevision": dst.Current.Revision,
		"folderRevision": branch.Current.Revision, "version": branch.Version, "generation": branch.Generation,
	})
	var moved fb.FolderRecord
	decode(call(first, "POST", move, moveBody, 200), &moved)
	if moved.ID != folder.ID || moved.Parent != to.ID || moved.Name != folder.Name || moved.Revision != branch.Current.Revision+1 {
		t.Fatalf("move result %+v", moved)
	}
	call(first, "POST", move, moveBody, 409)
	const folderRename = "/api/files/folders/rename"
	collisionFolder := mkdir(first, view(first, to.ID), "Vendor")
	renameParent := view(first, to.ID)
	requestRename := func(name string) []byte {
		body, err := json.Marshal(map[string]any{
			"parent": to.ID, "folder": moved.ID, "name": name, "parentRevision": renameParent.Current.Revision,
			"folderRevision": moved.Revision, "version": renameParent.Version, "generation": renameParent.Generation,
		})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	renameBody := requestRename("已归档合同")
	call(first, "POST", folderRename, renameBody, 403, map[string]string{"Origin": "https://other.invalid"})
	call(first, "POST", folderRename, renameBody, 401, map[string]string{"X-Happy-Session": ""})
	call(first, "POST", folderRename, append([]byte(`{"version":1,`), renameBody[1:]...), 400)
	call(first, "POST", folderRename, requestRename("VENDOR"), 409)
	var renamedFolder fb.FolderRecord
	decode(call(first, "POST", folderRename, renameBody, 200), &renamedFolder)
	if renamedFolder.ID != moved.ID || renamedFolder.Parent != moved.Parent || renamedFolder.Name != "已归档合同" || renamedFolder.Revision != moved.Revision+1 {
		t.Fatalf("renamedFolder: %+v", renamedFolder)
	}
	call(first, "POST", folderRename, renameBody, 409)
	moved = renamedFolder
	if got, e := os.ReadFile(flatIndex); e != nil || !bytes.Equal(before, got) {
		t.Fatal("folder activity rewrote the old flat index")
	}
	checkFlat(first, old1, firstBytes)
	checkFlat(first, old2, secondBytes)
	stop()
	if len(fixture) > 0 {
		f := fixture[0]
		for _, mode := range []string{"absent", "replacement", "readonly", "replacement-readonly"} {
			f.change(t, mode)
			isolated, stopIsolated := start(false)
			login(isolated)
			var problem struct{ Code string }
			decode(call(isolated, "GET", list+"root", nil, 503), &problem)
			want := "files_storage_unavailable"
			// Read-only describes only the configured location, not
			// the identity or contents of the mounted volume.
			if mode == "readonly" || mode == "replacement-readonly" {
				want = "files_storage_read_only"
			}
			if problem.Code != want {
				t.Fatalf("storage %s: want %s, got %s", mode, want, problem.Code)
			}
			deniedCreate, err := json.Marshal(fb.FolderCreateRequest{
				Parent: "root", ParentRevision: 1, Version: 1, Generation: 1, Name: "must-not-exist",
			})
			if err != nil {
				t.Fatal(err)
			}
			decode(call(isolated, "POST", create, deniedCreate, 503), &problem)
			if problem.Code != want {
				t.Fatalf("storage %s write refusal: want %s, got %s", mode, want, problem.Code)
			}
			stopIsolated()
			if mode != "readonly" {
				p := filepath.Join(f.path, "private-files-v1")
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("storage %s created or adopted a substitute: %v", mode, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(dir, "private-folders-v1")); !os.IsNotExist(err) {
				t.Fatalf("storage %s fell back to the application volume: %v", mode, err)
			}
		}
		f.change(t, "original")
	}
	next, stopNext := start(false)
	call(first, "GET", list+"root", nil, 401)
	login(next)
	got := view(next, project.ID)
	if len(got.Children) != 1 || got.Children[0] != child {
		t.Fatalf("after restart %+v", got)
	}
	if oldParent := view(next, from.ID); len(oldParent.Children) != 0 {
		t.Fatalf("old parent after restart: %+v", oldParent)
	}
	if newParent := view(next, to.ID); len(newParent.Children) != 2 || !slices.Contains(newParent.Children, moved) || !slices.Contains(newParent.Children, collisionFolder) {
		t.Fatalf("new parent after restart: %+v", newParent)
	}
	if reopenedBranch := view(next, folder.ID); len(reopenedBranch.Children) != 1 || reopenedBranch.Children[0] != nested {
		t.Fatalf("moved child after restart: %+v", reopenedBranch)
	}
	var files []fb.Item
	decode(call(next, "GET", items+folder.ID, nil, 200), &files)
	if len(files) != 1 || files[0] != placed {
		t.Fatalf("files after restart: %+v", files)
	}
	downloadFor := func(parent string, status int) []byte {
		return jsonCall(next, download, map[string]any{"parent": parent, "fileId": placed.ID, "revision": placed.Revision, "sha256": placed.SHA256}, status)
	}
	ranged := func(c *http.Client, parent string, item fb.Item, span, validator string, extra ...map[string]string) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(fb.FolderDownloadRequest{Parent: parent, FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
		r, _ := http.NewRequest("GET", origin+"/api/files/folders/download-range", nil)
		r.Header.Set("X-Happy-Session", stamps[c])
		r.Header.Set("X-Happy-Folder-Download", base64.RawURLEncoding.EncodeToString(raw))
		if span != "" {
			r.Header.Set("Range", span)
		}
		if validator != "" {
			r.Header.Set("If-Range", validator)
		}
		for _, h := range extra {
			for name, value := range h {
				r.Header.Set(name, value)
			}
		}
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	rangeBody := func(r *http.Response, status int, expectedRange string) []byte {
		t.Helper()
		defer r.Body.Close()
		body, e := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024+1))
		if r.StatusCode != status || r.Header.Get("Content-Range") != expectedRange || e != nil {
			t.Fatalf("range response status=%d content-range=%q read=%v size=%d", r.StatusCode, r.Header.Get("Content-Range"), e, len(body))
		}
		return body
	}
	downloadFor(to.ID, 404)
	if largeWitness {
		res := ranged(next, folder.ID, placed, "", "")
		etag := res.Header.Get("ETag")
		if !regexp.MustCompile(`^"[0-9a-f]{64}"$`).MatchString(etag) || res.Header.Get("Accept-Ranges") != "bytes" {
			res.Body.Close()
			t.Fatalf("expected strong download validator, got %q", etag)
		}
		if res.StatusCode != 200 || res.ContentLength != int64(len(payload)) {
			res.Body.Close()
			t.Fatalf("stream headers: %d length %d", res.StatusCode, res.ContentLength)
		}
		prefix := make([]byte, 64<<10)
		_, e := io.ReadFull(res.Body, prefix)
		res.Body.Close()
		if e != nil || !bytes.Equal(prefix, payload[:len(prefix)]) {
			t.Fatalf("incomplete stream prefix: %v", e)
		}
		for deadline := time.Now().Add(6 * time.Second); ; {
			control, _ := http.NewRequest("GET", origin+list+folder.ID, nil)
			control.Header.Set("X-Happy-Session", stamps[next])
			ob, e := next.Do(control)
			if e != nil {
				t.Fatal(e)
			}
			var l fb.FolderListing
			decodeErr := json.NewDecoder(ob.Body).Decode(&l)
			ob.Body.Close()
			if ob.StatusCode == 200 {
				if decodeErr != nil || !slices.Contains(l.Items, placed) {
					t.Fatalf("data after download cancellation: %+v %v", l, decodeErr)
				}
				break
			}
			if ob.StatusCode != 429 || time.Now().After(deadline) {
				t.Fatalf("canceled download retained gateway lease: %d", ob.StatusCode)
			}
			time.Sleep(15 * time.Millisecond)
		}
		window := fmt.Sprintf("bytes %d-%d/%d", len(prefix), len(payload)-1, len(payload))
		tail := ranged(next, folder.ID, placed, fmt.Sprintf("bytes=%d-", len(prefix)), etag)
		if tail.Header.Get("ETag") != etag || tail.ContentLength != int64(len(payload)-len(prefix)) {
			tail.Body.Close()
			t.Fatal("resume descriptor or length did not match")
		}
		if combined := append(prefix, rangeBody(tail, 206, window)...); !bytes.Equal(combined, payload) {
			t.Fatal("resumed file differed from original")
		}
		t.Log("actual HTTPS reconnect resumed the 16 MiB file at byte 65536 with exact SHA-256 and bytes")
	} else {
		prefix := ranged(next, folder.ID, placed, "bytes=0-1", "")
		etag := prefix.Header.Get("ETag")
		if etag == "" || !bytes.Equal(rangeBody(prefix, 206, "bytes 0-1/6"), payload[:2]) {
			t.Fatal("closed byte range did not isolate the first two bytes")
		}
		if got := rangeBody(ranged(next, folder.ID, placed, "bytes=2-", `"superseded"`), 200, ""); !bytes.Equal(got, payload) {
			t.Fatal("If-Range mismatch did not return the unmodified full representation")
		}
		rangeBody(ranged(next, folder.ID, placed, "bytes=6-", etag), 416, "bytes */6")
		rangeBody(ranged(next, folder.ID, placed, "bytes=1-", etag, map[string]string{"Sec-Fetch-Site": "cross-site"}), 403, "")
		rangeBody(ranged(next, folder.ID, placed, "bytes=1-", etag, map[string]string{"X-Happy-Session": ""}), 401, "")
	}
	if got := downloadFor(folder.ID, 200); !bytes.Equal(got, payload) {
		t.Fatal("folder file changed after move/restart")
	}
	t.Logf("HTTPS %d byte upload, move, restart and download preserved exact bytes", len(payload))
	t.Log("HTTPS folder rename and move: exact Unicode name, stable ID and descendant survived restart; collision and stale requests rejected, old flat media unchanged")
	checkFlat(next, old1, firstBytes)
	checkFlat(next, old2, secondBytes)
	if raw, e := os.ReadFile(flatIndex); e != nil || !bytes.Equal(raw, before) {
		t.Fatal("restart changed old flat index")
	}
	// The exact-size wire test deliberately stops here. The ordinary fixture
	// covers the independent frontend, rename, move and recycle sequences
	// without re-hashing the maximum-sized witness on each request.
	if largeWitness {
		stopNext()
		return
	}
	if script := os.Getenv("HAPPY_FOLDER_UI_WITNESS_SCRIPT"); script != "" {
		// The witness runs against the old console's bundle, now under /legacy.
		html := call(next, "GET", "/legacy/", nil, 200)
		asset := regexp.MustCompile(`src="(/assets/[A-Za-z0-9_-]+\.js)"`).FindSubmatch(html)
		if len(asset) != 2 {
			t.Fatal("no embedded application script")
		}
		res, err := next.Get(origin + string(asset[1]))
		if err != nil {
			t.Fatal(err)
		}
		js, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || (!bytes.Contains(js, []byte("owned-folders-toggle")) || !bytes.Contains(js, []byte("owned-folder-confirm")) || !bytes.Contains(js, []byte("owned-folder-upload")) || !bytes.Contains(js, []byte("owned-folder-move-file-")) || !bytes.Contains(js, []byte("owned-folder-rename-file-")) || !bytes.Contains(js, []byte("owned-folder-rename-dir-"))) {
			t.Fatal("native process did not serve the integrated Files pane")
		}
		u, _ := url.Parse(origin)
		var cookies []string
		for _, item := range next.Jar.Cookies(u) {
			cookies = append(cookies, item.Name+"="+item.Value)
		}
		input, _ := json.Marshal(map[string]string{"origin": origin, "cookie": strings.Join(cookies, "; "), "stamp": stamps[next], "parent": project.ID, "destination": to.ID})
		ctx, cancel := context.WithTimeout(t.Context(), scriptTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "node", "--experimental-strip-types", script)
		cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+caPath)
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("ordinary folder frontend transport verified")) {
			t.Fatalf("native frontend witness failed: %v %s", err, out)
		}
		if !bytes.Contains(out, []byte("actual frontend renamed the HTTPS folder and verified the exact result")) {
			t.Fatal("frontend did not verify the renamed folder")
		}
		if !bytes.Contains(out, []byte("actual frontend combined prefix and one HTTPS 206 response")) {
			t.Fatal("frontend range witness did not observe a validated partial HTTPS response")
		}
		if !bytes.Contains(out, []byte("actual frontend recovered accepted HTTPS upload offset and finalized once")) {
			t.Fatal("frontend upload witness did not recover the acknowledged server offset")
		}
		if !bytes.Contains(out, []byte("actual frontend reconciled a lost HTTPS rename receipt by reading once without another submission")) {
			t.Fatal("frontend did not verify committed rename after receipt loss without replay")
		}
		t.Logf("served integrated JavaScript %s; production TypeScript transport resolved a lost rename receipt via HTTPS without replay, and resumed download/upload", asset[1])
	}
	const fileMove = "/api/files/folders/move-file"
	mkdir(next, view(next, from.ID), "扫描.BIN")
	current, blocked := view(next, folder.ID), view(next, from.ID)
	collision := map[string]any{
		"from": folder.ID, "to": from.ID, "fileId": placed.ID,
		"fromRevision": current.Current.Revision, "toRevision": blocked.Current.Revision,
		"fileRevision": placed.Revision, "version": current.Version, "generation": current.Generation,
	}
	jsonCall(next, fileMove, collision, 409)
	if !slices.Contains(view(next, folder.ID).Items, placed) || len(view(next, from.ID).Items) != 0 {
		t.Fatal("rejected collision changed either listing")
	}
	newPlace := view(next, to.ID)
	request := map[string]any{
		"from": folder.ID, "to": to.ID, "fileId": placed.ID,
		"fromRevision": current.Current.Revision, "toRevision": newPlace.Current.Revision,
		"fileRevision": placed.Revision, "version": current.Version, "generation": current.Generation,
	}
	var transferred fb.Item
	decode(jsonCall(next, fileMove, request, 200), &transferred)
	wantMoved := placed
	wantMoved.Revision++
	if transferred != wantMoved {
		t.Fatalf("move file receipt %+v", transferred)
	}
	jsonCall(next, fileMove, request, 409)
	if len(view(next, folder.ID).Items) != 0 {
		t.Fatal("file remains in source")
	}
	stopNext()
	reopened, stopReopened := start(false)
	login(reopened)
	tgt := view(reopened, to.ID)
	if !slices.Contains(tgt.Items, transferred) {
		t.Fatalf("missing moved file on restart: %+v", tgt.Items)
	}
	q := map[string]any{"parent": folder.ID, "fileId": transferred.ID, "revision": transferred.Revision, "sha256": transferred.SHA256}
	jsonCall(reopened, download, q, 404)
	q["parent"] = to.ID
	q["revision"] = placed.Revision
	jsonCall(reopened, download, q, 409)
	q["revision"] = transferred.Revision
	if !bytes.Equal(jsonCall(reopened, download, q, 200), payload) {
		t.Fatal("standalone moved file bytes changed")
	}
	checkFlat(reopened, old1, firstBytes)
	checkFlat(reopened, old2, secondBytes)
	if raw, e := os.ReadFile(flatIndex); e != nil || !bytes.Equal(raw, before) {
		t.Fatal("file move changed legacy index")
	}
	const fileRename = "/api/files/folders/rename-file"
	mkdir(reopened, view(reopened, to.ID), "Blocked.BIN")
	beforeRename := view(reopened, to.ID)
	renaming := map[string]any{
		"parent": to.ID, "fileId": transferred.ID, "fileRevision": transferred.Revision,
		"parentRevision": beforeRename.Current.Revision, "version": beforeRename.Version, "generation": beforeRename.Generation,
		"name": "blocked.bin",
	}
	jsonCall(reopened, fileRename, renaming, 409)
	if !slices.Contains(view(reopened, to.ID).Items, transferred) {
		t.Fatal("rename conflict changed source")
	}
	renaming["name"] = "审阅完成.bin"
	var renamed fb.Item
	decode(jsonCall(reopened, fileRename, renaming, 200), &renamed)
	expected := transferred
	expected.Name = "审阅完成.bin"
	expected.Revision++
	if renamed != expected {
		t.Fatalf("unexpected rename result %+v", renamed)
	}
	jsonCall(reopened, fileRename, renaming, 409)
	jsonCall(reopened, download, q, 409)
	rangeBody(ranged(reopened, to.ID, transferred, "bytes=1-", ""), 409, "")
	stopReopened()
	// Kill the service without a shutdown hook after the trash mutation is
	// acknowledged. Reopening must read the durable operation, not RAM.
	final, stopFinal := start(true)
	login(final)
	if !slices.Contains(view(final, to.ID).Items, renamed) {
		t.Fatal("renamed item missing after restart")
	}
	q["revision"] = renamed.Revision
	if !bytes.Equal(jsonCall(final, download, q, 200), payload) {
		t.Fatal("renamed payload changed")
	}
	checkFlat(final, old1, firstBytes)
	checkFlat(final, old2, secondBytes)
	if raw, e := os.ReadFile(flatIndex); e != nil || !bytes.Equal(raw, before) {
		t.Fatal("rename changed original flat data")
	}
	const trashPath = "/api/files/folders/trash-file"
	const restorePath = "/api/files/folders/restore-file"
	visibility := func(l fb.FolderListing, item fb.Item) fb.FolderFileTrashRequest {
		return fb.FolderFileTrashRequest{Parent: l.Current.ID, FileID: item.ID, FileRevision: item.Revision,
			ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	trashReq := visibility(view(final, to.ID), renamed)
	var trashed fb.Item
	decode(jsonCall(final, trashPath, trashReq, 200), &trashed)
	if !trashed.Trashed || trashed.SHA256 != renamed.SHA256 || trashed.Revision != renamed.Revision+1 {
		t.Fatalf("trash response %+v", trashed)
	}
	jsonCall(final, restorePath, trashReq, 409)
	stopFinal()
	restoring, stopRestoring := start(false)
	login(restoring)
	storedTrash := view(restoring, to.ID)
	if slices.Contains(storedTrash.Items, trashed) || !slices.Contains(storedTrash.Trash, trashed) {
		t.Fatalf("trash missing or visible in active list after restart: %+v", storedTrash)
	}
	q["revision"] = trashed.Revision
	jsonCall(restoring, download, q, 409)
	var restored fb.Item
	decode(jsonCall(restoring, restorePath, visibility(storedTrash, trashed), 200), &restored)
	q["revision"] = restored.Revision
	if restored.Trashed || restored.Revision != trashed.Revision+1 || restored.ID != renamed.ID ||
		!bytes.Equal(jsonCall(restoring, download, q, 200), payload) {
		t.Fatalf("restored payload differs: %+v", restored)
	}
	checkFlat(restoring, old1, firstBytes)
	checkFlat(restoring, old2, secondBytes)
	if raw, e := os.ReadFile(flatIndex); e != nil || !bytes.Equal(raw, before) {
		t.Fatal("trash/restore changed original flat index")
	}
	if os.Getenv("HAPPY_FOLDER_UPLOAD_RESUME_WITNESS") == "1" {
		const path = "/api/files/folders/upload-resume"
		const chunkLimit = 512 << 10
		sampleSize := (2 << 20) + 17
		if resumeMaxWitness {
			sampleSize = int(fb.MaxFolderUploadBytes)
		}
		pattern := []byte("happy synthetic resumable file\x00")
		sample := bytes.Repeat(pattern, 1+sampleSize/len(pattern))[:sampleSize]
		current := view(restoring, to.ID)
		type reply struct {
			ID           string
			Offset, Size int
			Item         *fb.Item
		}
		mark := func(meta any) string {
			t.Helper()
			b, e := json.Marshal(meta)
			if e != nil {
				t.Fatal(e)
			}
			return base64.RawURLEncoding.EncodeToString(b)
		}
		resume := func(c *http.Client, meta any, body []byte, status int) reply {
			t.Helper()
			var out reply
			b := call(c, "POST", path, body, status, map[string]string{"Content-Type": "application/octet-stream", "X-Happy-Folder-Resume": mark(meta)})
			if status < 300 {
				decode(b, &out)
			}
			return out
		}
		begin := map[string]any{"action": "start", "id": "", "offset": 0, "size": len(sample), "sha256": hashFolderFixture(sample),
			"upload": fb.FolderUploadRequest{Parent: to.ID, Name: "续传验收.bin", ParentRevision: current.Current.Revision, Version: current.Version, Generation: current.Generation}}
		started := resume(restoring, begin, nil, 201)
		if started.ID == "" || started.Offset != 0 || started.Size != len(sample) {
			t.Fatal(started)
		}
		meta := func(action string, offset int) map[string]any {
			return map[string]any{"action": action, "id": started.ID, "offset": offset, "size": 0, "upload": nil, "sha256": ""}
		}
		resume(restoring, meta("finish", 0), nil, 409)
		resume(restoring, meta("chunk", 0), sample[:chunkLimit], 200)
		if len(view(restoring, to.ID).Items) != len(current.Items) {
			t.Fatal("partial bytes published before finish")
		}
		// Tear down a different TLS connection partway through its chunk; the accepted offset must not move.
		interrupted, e := tls.Dial("tcp4", bind, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(e)
		}
		jarURL, e := url.Parse(origin + path)
		if e != nil {
			t.Fatal(e)
		}
		var cookie []string
		for _, c := range restoring.Jar.Cookies(jarURL) {
			cookie = append(cookie, c.Name+"="+c.Value)
		}
		_, e = fmt.Fprintf(interrupted, "POST %s HTTP/1.1\r\nHost: localhost:%s\r\nOrigin: %s\r\nX-Happy-Session: %s\r\nCookie: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-Folder-Resume: %s\r\nContent-Length: %d\r\n\r\nx",
			path, port, origin, stamps[restoring], strings.Join(cookie, "; "), mark(meta("chunk", chunkLimit)), chunkLimit)
		if e != nil {
			t.Fatal(e)
		}
		interrupted.Close()
		measured := resume(restoring, meta("status", 0), nil, 200)
		if measured.Offset != chunkLimit {
			t.Fatalf("failed partial write altered confirmed offset: %+v", measured)
		}
		resume(restoring, meta("chunk", 0), sample[:chunkLimit], 409)
		for offset := measured.Offset; offset < len(sample); {
			next := min(offset+chunkLimit, len(sample))
			receipt := resume(restoring, meta("chunk", offset), sample[offset:next], 200)
			if receipt.Offset != next {
				t.Fatal(receipt)
			}
			offset = next
		}
		completed := resume(restoring, meta("finish", 0), nil, 201)
		if completed.Item == nil || completed.Item.Bytes != int64(len(sample)) || completed.Item.SHA256 != hashFolderFixture(sample) {
			t.Fatal(completed)
		}
		resume(restoring, meta("finish", 0), nil, 404)
		item := completed.Item
		query := fb.FolderDownloadRequest{Parent: to.ID, FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}
		if !bytes.Equal(jsonCall(restoring, download, query, 200), sample) {
			t.Fatal("resumed HTTPS upload bytes differ")
		}
		stopRestoring()
		observed, stopObserved := start(false)
		login(observed)
		if !bytes.Equal(jsonCall(observed, download, query, 200), sample) {
			t.Fatal("completed resumed file did not persist after restart")
		}
		checkFlat(observed, old1, firstBytes)
		checkFlat(observed, old2, secondBytes)
		stopObserved()
		t.Logf("resumed upload after partial TLS chunk: confirmed %d-byte prefix; one exact %d-byte file persisted after restart", measured.Offset, len(sample))
	}
	stopRestoring()
	t.Log("HTTPS file trash survived abrupt termination and restart, denied download while trashed, and restored exact bytes")
	t.Log("HTTPS standalone rename persisted after restart; old download stale and exact bytes preserved")
	t.Log("HTTPS individual file move survived a new login and restart, with exact original bytes")
}

func hashFolderFixture(raw []byte) string {
	v := sha256.Sum256(raw)
	return hex.EncodeToString(v[:])
}
