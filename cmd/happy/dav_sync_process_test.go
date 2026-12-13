package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/identity"
)

func TestNativeDAVSyncCopiesOnlyMissingReviewedFiles(t *testing.T) {
	const start = "/source/Q4/"
	const finish = "/target/backups/"
	const password = "only an owned fixture password"
	const newName = "审计 Q4.bin"
	const existing = "keep.txt"
	const leftCopy = "目标版本.txt"
	const rightCopy = "来源版本.txt"
	const batchName = "第二个冲突.txt"
	const batchLeftCopy = "第二个目标版本.txt"
	const batchRightCopy = "第二个来源版本.txt"
	const batchLeftBody = "second left original"
	const batchRightBody = "second right original"
	const secondName = "第二份.txt"
	const secondBytes = "second independent bytes\x00"
	const sourceBytes = "\x00\xff准确"
	const backName = "反向 项目.txt"
	const backBytes = "registered reverse test bytes"
	const nestedFile = "复杂 Q4.bin"
	const nestedData = "nested real HTTPS file\x00"
	const empty = "空目录"
	const reverseFolder = "from-right"
	const reverseNestedFile = "右方 Q4.bin"
	const reverseNestedBytes = "right-only recursive binary\x00"
	const reverseEmpty = "空目录-乙"

	var treeMode atomic.Bool
	var between, splitViews atomic.Bool
	var leftMu sync.Mutex
	var leftBackContent, leftConflictCopy string
	var conflictMode atomic.Bool
	var refuseConflictCopy atomic.Bool
	leftOriginal := "source existing"
	var leftPuts int
	var batchMode atomic.Bool
	var batchCopy string
	batchLeftOriginal := batchLeftBody

	var sourceRevision atomic.Int32
	type item struct {
		content, tag string
		directory    bool
	}
	leftTree := map[string]map[string]item{}

	list := func(w http.ResponseWriter, base string, rows map[string]item) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(207)
		fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`)
		names := make([]string, 0, len(rows))
		for n := range rows {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range append([]string{""}, names...) {
			row := rows[name]
			suffix := name
			if row.directory {
				suffix += "/"
			}
			href := (&url.URL{Path: base + suffix}).EscapedPath()
			typ, tag := "", ""
			if row.directory || name == "" {
				typ = "<d:collection/>"
			}
			if row.tag != "" {
				tag = "<d:getetag>" + row.tag + "</d:getetag>"
			}
			fmt.Fprintf(w, `<d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype>%s</d:resourcetype>%s</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, href, typ, tag)
		}
		fmt.Fprint(w, `</d:multistatus>`)
	}
	checkAuth := func(w http.ResponseWriter, r *http.Request, user string) bool {
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != password {
			t.Errorf("wrong bound credential for %s", user)
			w.WriteHeader(401)
			return false
		}
		return true
	}
	a := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := "readonly"
		if u, _, _ := r.BasicAuth(); between.Load() && u == "reverse-create" {
			user = "reverse-create"
		}
		if !checkAuth(w, r, user) {
			return
		}
		leftMu.Lock()
		defer leftMu.Unlock()
		tag := fmt.Sprintf("\"v%d\"", sourceRevision.Load())
		if treeMode.Load() {
			dst := r.URL.Path
			if strings.HasPrefix(dst, start+reverseFolder+"/") {
				if r.Method == "PROPFIND" {
					current, exists := leftTree[dst]
					if !exists {
						w.WriteHeader(404)
						return
					}
					list(w, dst, current)
					return
				}
				parent := dst[:strings.LastIndex(strings.TrimSuffix(dst, "/"), "/")+1]
				name := strings.TrimSuffix(strings.TrimPrefix(dst, parent), "/")
				rows, exists := leftTree[parent]
				row, has := rows[name]
				switch r.Method {
				case "MKCOL":
					if user != "reverse-create" || r.Header.Get("If-None-Match") != "*" {
						t.Error("recursive source create used wrong authority")
						w.WriteHeader(403)
						return
					}
					if _, have := leftTree[dst]; have || has {
						w.WriteHeader(412)
						return
					}
					if parent != start && !exists {
						w.WriteHeader(409)
						return
					}
					if parent != start {
						rows[name] = item{directory: true}
					}
					leftTree[dst] = map[string]item{}
					w.WriteHeader(201)
				case "PUT":
					if user != "reverse-create" || r.Header.Get("If-None-Match") != "*" || name != reverseNestedFile || !exists {
						t.Error("recursive source PUT used wrong authority")
						w.WriteHeader(403)
						return
					}
					if has {
						w.WriteHeader(412)
						return
					}
					raw, e := io.ReadAll(r.Body)
					if e != nil {
						w.WriteHeader(500)
						return
					}
					rows[name] = item{content: string(raw), tag: `"left-recursive"`}
					w.WriteHeader(201)
				case "HEAD", "GET":
					if !has {
						w.WriteHeader(404)
						return
					}
					w.Header().Set("ETag", row.tag)
					if r.Method == "GET" {
						io.WriteString(w, row.content)
					}
				default:
					t.Errorf("unexpected reverse nested write: %s", r.Method)
					w.WriteHeader(405)
				}
				return
			}
			switch {
			case r.Method == "PROPFIND" && r.URL.Path == start+"nested/":
				list(w, r.URL.Path, map[string]item{nestedFile: {nestedData, tag, false}, empty: {"", "", true}})
				return
			case r.Method == "PROPFIND" && r.URL.Path == start+"nested/"+empty+"/":
				list(w, r.URL.Path, nil)
				return
			case r.Method == "GET" && r.URL.Path == start+"nested/"+nestedFile && r.Header.Get("If-Match") == tag:
				w.Header().Set("ETag", tag)
				io.WriteString(w, nestedData)
				return
			}
		}
		if r.Method == "PROPFIND" && r.URL.Path == start {
			view := map[string]item{newName: {sourceBytes, tag, false}, secondName: {secondBytes, tag, false}, existing: {leftOriginal, `"original"`, false}, "nested": {"", "", true}}
			if _, exists := leftTree[start+reverseFolder+"/"]; exists {
				view[reverseFolder] = item{directory: true}
			}
			if leftBackContent != "" {
				view[backName] = item{leftBackContent, `"left-new"`, false}
			}
			if leftConflictCopy != "" {
				view[leftCopy] = item{leftConflictCopy, `"left-copy"`, false}
			}
			if batchMode.Load() {
				view[batchName] = item{batchLeftOriginal, `"batch-original"`, false}
				if batchCopy != "" {
					view[batchLeftCopy] = item{batchCopy, `"batch-copied"`, false}
				}
			}
			if splitViews.Load() && user == "reverse-create" {
				delete(view, existing)
			}
			list(w, start, view)
			return
		}
		if batchMode.Load() && r.URL.Path == start+batchName && r.Method == "GET" && r.Header.Get("If-Match") == `"batch-original"` {
			w.Header().Set("ETag", `"batch-original"`)
			io.WriteString(w, batchLeftOriginal)
			return
		}
		if batchMode.Load() && r.URL.Path == start+batchLeftCopy {
			switch r.Method {
			case "HEAD", "GET":
				if batchCopy == "" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("ETag", `"batch-copied"`)
				if r.Method == "GET" {
					io.WriteString(w, batchCopy)
				}
			case "PUT":
				if user != "reverse-create" || r.Header.Get("If-None-Match") != "*" || batchCopy != "" {
					t.Error("unsafe batch conflict write on source")
					w.WriteHeader(412)
					return
				}
				if refuseConflictCopy.Load() {
					w.WriteHeader(412)
					return
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
				batchCopy = string(raw)
				w.WriteHeader(201)
			default:
				t.Error("unexpected batch conflict mutation", r.Method)
				w.WriteHeader(405)
			}
			return
		}
		if conflictMode.Load() && r.URL.Path == start+existing && r.Method == "GET" && r.Header.Get("If-Match") == `"original"` {
			w.Header().Set("ETag", `"original"`)
			io.WriteString(w, leftOriginal)
			return
		}
		if conflictMode.Load() && r.URL.Path == start+leftCopy {
			switch r.Method {
			case "HEAD", "GET":
				if leftConflictCopy == "" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("ETag", `"left-copy"`)
				if r.Method == "GET" {
					io.WriteString(w, leftConflictCopy)
				}
			case "PUT":
				if user != "reverse-create" || r.Header.Get("If-None-Match") != "*" {
					t.Error("unsafe conflict write on source")
					w.WriteHeader(403)
					return
				}
				if leftConflictCopy != "" || refuseConflictCopy.Load() {
					w.WriteHeader(412)
					return
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(500)
					return
				}
				leftConflictCopy = string(raw)
				w.WriteHeader(201)
			default:
				t.Error("conflict mode attempted mutation other than create")
				w.WriteHeader(405)
			}
			return
		}
		if between.Load() && r.URL.Path == start+backName {
			switch r.Method {
			case "HEAD", "GET":
				if leftBackContent == "" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("ETag", `"left-new"`)
				if r.Method == "GET" {
					io.WriteString(w, leftBackContent)
				}
			case "PUT":
				if user != "reverse-create" || r.Header.Get("If-None-Match") != "*" {
					t.Error("reverse PUT lacked its separate create-only authority")
					w.WriteHeader(403)
					return
				}
				if leftBackContent != "" {
					w.WriteHeader(412)
					return
				}
				raw, e := io.ReadAll(r.Body)
				if e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				leftBackContent = string(raw)
				leftPuts++
				w.WriteHeader(201)
			default:
				t.Error("unexpected reverse mutation", r.Method)
				w.WriteHeader(405)
			}
			return
		}
		if r.Method == "GET" && (r.URL.Path == start+newName || r.URL.Path == start+secondName) && r.Header.Get("If-Match") == tag {
			w.Header().Set("ETag", tag)
			data := sourceBytes
			if r.URL.Path == start+secondName {
				data = secondBytes
			}
			io.WriteString(w, data)
			return
		}
		t.Errorf("unexpected source request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(404)
	}))
	defer a.Close()
	var mu sync.Mutex
	rows := map[string]item{existing: {"do not replace", `"prior"`, false}}
	puts := 0
	var mkdirs, nestedPuts int
	var rejectEmpty bool
	treeDest := map[string]map[string]item{}
	mode := ""
	crashAtSecondWrite := make(chan struct{}, 1)
	b := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := "createonly"
		if u, _, _ := r.BasicAuth(); between.Load() && u == "reverse-read" {
			user = "reverse-read"
		}
		if !checkAuth(w, r, user) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if treeMode.Load() && (strings.HasPrefix(r.URL.Path, finish+"nested/") || strings.HasPrefix(r.URL.Path, finish+reverseFolder+"/")) {
			dst := r.URL.Path
			if r.Method == "PROPFIND" {
				found, exists := treeDest[dst]
				if !exists {
					w.WriteHeader(404)
					return
				}
				list(w, dst, found)
				return
			}
			parent := dst[:strings.LastIndex(strings.TrimSuffix(dst, "/"), "/")+1]
			name := strings.TrimSuffix(strings.TrimPrefix(dst, parent), "/")
			parentRows := treeDest[parent]
			if parent == finish {
				parentRows = rows
			}
			if parentRows == nil {
				w.WriteHeader(409)
				return
			}
			row, has := parentRows[name]
			switch r.Method {
			case "MKCOL":
				if !strings.HasSuffix(dst, "/") || r.Header.Get("If-None-Match") != "*" {
					t.Error("unconditional MKCOL")
					w.WriteHeader(400)
					return
				}
				if has || rejectEmpty && name == empty {
					w.WriteHeader(412)
					return
				}
				parentRows[name] = item{directory: true}
				treeDest[dst] = map[string]item{}
				mkdirs++
				w.WriteHeader(201)
			case "PUT":
				if has {
					w.WriteHeader(412)
					return
				}
				if name != nestedFile || r.Header.Get("If-None-Match") != "*" {
					t.Error("unconditional or out-of-scope PUT")
					w.WriteHeader(400)
					return
				}
				contents, e := io.ReadAll(r.Body)
				if e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				parentRows[name] = item{content: string(contents), tag: `"nested-target"`}
				nestedPuts++
				w.WriteHeader(201)
			case "HEAD", "GET":
				if !has {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("ETag", row.tag)
				if r.Method == "GET" {
					io.WriteString(w, row.content)
				}
			default:
				t.Error("unexpected nested effect", r.Method)
				w.WriteHeader(405)
			}
			return
		}
		if r.Method == "PROPFIND" && r.URL.Path == finish {
			list(w, finish, rows)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, finish)
		if name != newName && name != secondName && (!between.Load() || name != backName) &&
			(!conflictMode.Load() || (name != existing && name != rightCopy)) &&
			(!batchMode.Load() || (name != batchName && name != batchRightCopy)) {
			t.Errorf("unexpected destination path %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		row, exists := rows[name]
		switch r.Method {
		case "HEAD", "GET":
			if !exists {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("ETag", row.tag)
			if r.Method == "GET" {
				if user == "reverse-read" && ((name != backName && ((!conflictMode.Load() || (name != existing && name != rightCopy)) &&
					(!batchMode.Load() || (name != batchName && name != batchRightCopy)))) || r.Header.Get("If-Match") != row.tag) {
					t.Error("reverse content was not bound to the reviewed version")
					w.WriteHeader(412)
					return
				}
				io.WriteString(w, row.content)
			}
		case "PUT":
			if user != "createonly" || name == backName || name == existing || name == batchName {
				t.Error("unexpected destination mutation authority")
				w.WriteHeader(403)
				return
			}
			puts++
			if r.Header.Get("If-None-Match") != "*" {
				t.Error("missing no-overwrite proof")
				w.WriteHeader(400)
				return
			}
			if mode == "racing" {
				rows[name] = item{"racing winner", `"winner"`, false}
				exists = true
			}
			if exists {
				w.WriteHeader(412)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			if mode == "unconfirmed" && name == secondName {
				raw = bytes.Repeat([]byte("X"), len(raw))
			}
			rows[name] = item{string(raw), `"destination"`, false}
			if mode == "kill" && name == secondName {
				crashAtSecondWrite <- struct{}{}
				<-r.Context().Done()
				return
			}
			w.WriteHeader(201)
		default:
			t.Errorf("unexpected mutation %s", r.Method)
			w.WriteHeader(405)
		}
	}))
	defer b.Close()

	dir := func() string {
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	data, reader, writer := dir(), dir(), dir()
	tmp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmp.Addr().String()
	tmp.Close()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := core.OpenNativeDAVRegistry(data, port)
	if err != nil {
		t.Fatal(err)
	}
	putSlot := func(cabinet, user string, sel core.NativeDAVSelection) string {
		id, err := reg.SourceID(sel)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"endpoint": sel.Collection, "caSHA256": fmt.Sprintf("%x", sha256.Sum256(sel.CA)), "username": user, "password": password})
		if err = os.WriteFile(filepath.Join(cabinet, id+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		return id
	}
	readSel, err := reg.Prepare(a.URL+"/source/", a.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	writeSel, err := reg.Prepare(b.URL+"/target/", b.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = reg.Publish(readSel); err != nil {
		t.Fatal(err)
	}
	_, digest, err := reg.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.AddSource(digest, writeSel); err != nil {
		t.Fatal(err)
	}
	from, to := putSlot(reader, "readonly", readSel), putSlot(writer, "createonly", writeSel)

	ca := reloadCA(t, 1)
	material, _ := ca.material(t, 2, time.Now().Add(time.Hour))
	input := filepath.Join(data, "tls.json")
	if err = os.WriteFile(input, material, 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned DAV sync fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := owner.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "dav-owner", DisplayName: "DAV owner"}, password)
	if err == nil {
		_, err = owner.Execute(plan.ID, true)
	}
	owner.Close()
	if err != nil {
		t.Fatal(err)
	}

	origin := "https://localhost:" + port
	// The witness includes several separately executed owner job commands.
	// A race-built helper normally waits one second on process exit; budget
	// the complete matrix without widening any package runtime I/O limits.
	witnessBudget := 80 * time.Second
	if os.Getenv("HAPPY_DAV_SYNC_WATCH_LONG") == "1" {
		witnessBudget = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), witnessBudget)
	defer cancel()
	args := []string{"--data=" + data, "--listen=" + addr, "--management-origin=" + origin, "--management-tls-input=" + input,
		"--files-dav-register-ui", "--files-dav-credential-dir=" + reader, "--files-dav-sync-writer-dir=" + writer}
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if bin := os.Getenv("HAPPY_DAV_SYNC_WITNESS_BINARY"); bin != "" {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	log, err := os.Create(filepath.Join(data, "process.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Log(string(raw))
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}}
	defer client.CloseIdleConnections()
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(35 * time.Millisecond) {
		res, err := client.Get(origin + "/api/auth/mode")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("native process not ready", err)
		}
	}
	var session, ownerStamp string
	call := func(path string, body any, want int) []byte {
		t.Helper()
		var raw []byte
		method := "GET"
		if body != nil {
			raw, _ = json.Marshal(body)
			method = "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if session != "" {
			req.Header.Set("X-Happy-Session", session)
			req.Header.Set("X-Happy-Owner", ownerStamp)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err = io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s %d want %d: %s %v", path, res.StatusCode, want, raw, err)
		}
		return raw
	}
	const syncPath = "/api/files/dav-source/sync"
	scope := core.NativeDAVSyncSelection{From: from, To: to, SourceFolder: []string{"Q4"}, TargetFolder: []string{"backups"}}
	call(syncPath+"/preview", scope, 403)
	call(syncPath+"/inspect", map[string]string{"observation": strings.Repeat("a", 64)}, 403)
	call("/api/login", map[string]string{"username": "dav-owner", "password": password}, 200)
	var stamps struct{ SessionStamp, OwnerStamp string }
	if json.Unmarshal(call("/api/state", nil, 200), &stamps) != nil || stamps.OwnerStamp == "" {
		t.Fatal("owner session unavailable")
	}
	session, ownerStamp = stamps.SessionStamp, stamps.OwnerStamp
	call(syncPath, nil, 200)
	var observation string
	reviewed := func() string {
		var out struct {
			ID, Observation string
			Plan            davsource.SyncPlan
		}
		if json.Unmarshal(call(syncPath+"/preview", scope, 200), &out) != nil || out.ID == "" || len(out.Plan.Missing) != 2 ||
			out.Plan.Missing[0].Name != newName || out.Plan.Missing[1].Name != secondName || len(out.Plan.Occupied) != 1 || out.Plan.Occupied[0] != existing || out.Plan.Subdirectories != 1 {
			t.Fatalf("unexpected review %+v", out)
		}
		if out.Observation != fmt.Sprintf("%x", sha256.Sum256([]byte(out.ID))) {
			t.Fatal("unbound read reference")
		}
		observation = out.Observation
		return out.ID
	}
	inspect := func(ref string, status int) []core.NativeDAVSyncCheck {
		t.Helper()
		raw := call(syncPath+"/inspect", map[string]string{"observation": ref}, status)
		if status != 200 {
			return nil
		}
		var out struct {
			Observation string
			Checks      []core.NativeDAVSyncCheck
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&out) != nil || out.Observation != ref || out.Checks == nil {
			t.Fatal("invalid observation, or received executable ID")
		}
		return out.Checks
	}
	apply := func(id string, want int) davsource.SyncReceipt {
		var receipt davsource.SyncReceipt
		raw := call(syncPath+"/apply", map[string]any{"planId": id, "confirm": true}, want)
		if strings.Contains(string(raw), password) {
			t.Fatal("credential leaked")
		}
		if err := json.Unmarshal(raw, &receipt); err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	initial := reviewed()
	inspect(observation, 412)
	sourceRevision.Add(1)
	apply(initial, 412)
	mu.Lock()
	if puts != 0 {
		t.Fatal("stale review wrote")
	}
	mu.Unlock()
	previous := observation
	approve := reviewed()
	inspect(observation, 412)
	call(syncPath+"/inspect", map[string]any{"observation": previous, "confirm": true}, 400)
	if len(inspect(previous, 200)) != 0 {
		t.Fatal("inspected unsent files")
	}
	// Neither successful nor refused observation may replace this approval.
	result := apply(approve, 200)
	inspect(previous, 412)
	expectChecks := func(second string) {
		t.Helper()
		got := inspect(observation, 200)
		if len(got) != 2 {
			t.Fatalf("checks: %+v", got)
		}
		for i, data := range []string{sourceBytes, secondBytes} {
			if got[i].Name != []string{newName, secondName}[i] || got[i].ToSource || got[i].Bytes != len(data) || got[i].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(data))) || got[i].State != []string{"bytesMatch", second}[i] {
				t.Fatalf("readback %d: %+v", i, got)
			}
		}
	}
	putSlot(writer, "different-account", writeSel)
	inspect(observation, 412)
	putSlot(writer, "createonly", writeSel)
	expectChecks("bytesMatch")
	if result.State != "completed" || len(result.Copied) != 2 || result.Copied[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(sourceBytes))) || result.Copied[1].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(secondBytes))) {
		t.Fatal("incorrect confirmation", result)
	}
	apply(approve, 412)
	mu.Lock()
	if rows[existing].content != "do not replace" || rows[newName].content != sourceBytes || rows[secondName].content != secondBytes || puts != 2 {
		t.Fatal("bad saved state")
	}
	delete(rows, newName)
	delete(rows, secondName)
	mode = "racing"
	mu.Unlock()
	result = apply(reviewed(), 409)
	if result.State != "stopped" || len(result.Copied) != 0 || result.Failed != newName {
		t.Fatal("race result", result)
	}
	if len(inspect(observation, 200)) != 0 {
		t.Fatal("checked a competing create")
	}
	mu.Lock()
	if rows[newName].content != "racing winner" {
		t.Fatal("race overwritten")
	}
	delete(rows, newName)
	mode = "unconfirmed"
	mu.Unlock()
	result = apply(reviewed(), 409)
	if result.State != "unconfirmed" || len(result.Copied) != 1 || result.Copied[0].Name != newName || result.Failed != secondName {
		t.Fatal("unverified bytes claimed", result)
	}
	mu.Lock()
	beforeInspection := puts
	mu.Unlock()
	expectChecks("bytesDifferent")
	mu.Lock()
	if puts != beforeInspection || rows[secondName].content != strings.Repeat("X", len(secondBytes)) {
		t.Fatal("inspection modified the destination")
	}
	mu.Unlock()

	// Exercise the standalone operator entry point using the same two real TLS
	// origins. No mutation is admitted until the separate job is armed.
	jobPath := filepath.Join(dir(), "job.json")
	job, _ := json.Marshal(map[string]any{"version": 1, "scope": scope, "intervalSeconds": 60})
	if err = os.WriteFile(jobPath, job, 0600); err != nil {
		t.Fatal(err)
	}
	jobCommand := func(journal, action, digest string) *exec.Cmd {
		args := []string{davSyncJobCommand, "--action=" + action, "--data=" + data, "--listen=" + addr, "--job=" + jobPath, "--reader-dir=" + reader, "--writer-dir=" + writer, "--journal-dir=" + journal}
		if digest != "" {
			args = append(args, "--approve="+digest)
		}
		if bin := os.Getenv("HAPPY_DAV_SYNC_WITNESS_BINARY"); bin != "" {
			return exec.CommandContext(ctx, bin, args...)
		}
		work := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		work.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		return work
	}
	jobCall := func(journal, action, digest string, success bool) core.DAVSyncJobStatus {
		t.Helper()
		cmd := jobCommand(journal, action, digest)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		if (err == nil) != success {
			t.Fatalf("job %s: %s %s %v", action, out.String(), stderr.String(), err)
		}
		var status core.DAVSyncJobStatus
		if out.Len() > 0 {
			if err = json.Unmarshal(out.Bytes(), &status); err != nil {
				t.Fatalf("invalid status after %s: %s %v", action, out.String(), err)
			}
		}
		return status
	}
	resetDestination := func(flag string) int {
		mu.Lock()
		defer mu.Unlock()
		delete(rows, newName)
		delete(rows, secondName)
		mode = flag
		return puts
	}
	totalWrites := func() int { mu.Lock(); defer mu.Unlock(); return puts }
	caseA := dir()
	before := resetDestination("")
	reviewedJob := jobCall(caseA, "inspect", "", true)
	jobCall(caseA, "tick", reviewedJob.Digest, false)
	armed := jobCall(caseA, "arm", reviewedJob.Digest, true)
	if armed.State.Phase != "ready" || totalWrites() != before {
		t.Fatal("administration performed a write")
	}
	done := jobCall(caseA, "tick", reviewedJob.Digest, true)
	if done.State.Phase != "ready" || done.State.Runs != 1 || len(done.State.Last.Copied) != 2 || totalWrites() != before+2 {
		t.Fatal("bad completed job", done)
	}
	early := jobCall(caseA, "tick", reviewedJob.Digest, true)
	if early.JournalDigest != done.JournalDigest || totalWrites() != before+2 {
		t.Fatal("cron repeated before due")
	}
	paused := jobCall(caseA, "pause", reviewedJob.Digest, true)
	jobCall(caseA, "tick", reviewedJob.Digest, false)
	jobCall(caseA, "resume", done.JournalDigest, false)
	resumed := jobCall(caseA, "resume", paused.JournalDigest, true)
	if resumed.State.Phase != "ready" || len(resumed.State.Last.Copied) != 2 || totalWrites() != before+2 {
		t.Fatal("invalid pause/resume", resumed)
	}

	caseB := dir()
	before = resetDestination("kill")
	crashApproval := jobCall(caseB, "inspect", "", true)
	jobCall(caseB, "arm", crashApproval.Digest, true)
	interrupted := jobCommand(caseB, "tick", crashApproval.Digest)
	if err = interrupted.Start(); err != nil {
		t.Fatal(err)
	}
	defer interrupted.Process.Kill()
	select {
	case <-crashAtSecondWrite:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled process did not reach held PUT")
	}
	attempting := jobCall(caseB, "status", "", true)
	if attempting.State.Phase != "attempting" || attempting.State.Runs != 1 || attempting.State.Last.State != "" {
		t.Fatal("no durable in-flight fence", attempting)
	}
	jobCall(caseB, "tick", crashApproval.Digest, false)
	if err = interrupted.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = interrupted.Wait(); err == nil {
		t.Fatal("process did not stop at the intended fault")
	}
	refused := jobCall(caseB, "tick", crashApproval.Digest, false)
	if refused.JournalDigest != attempting.JournalDigest || totalWrites() != before+2 {
		t.Fatal("unexpected crash retry", refused)
	}
	unlocked := jobCall(caseB, "resume", attempting.JournalDigest, true)
	if unlocked.State.Phase != "ready" || unlocked.State.Last.State != "previous_attempt_unconfirmed" || len(unlocked.State.Last.Copied) != 0 {
		t.Fatal("reconciliation manufactured success", unlocked)
	}

	if os.Getenv("HAPPY_DAV_SYNC_WATCH_LONG") == "1" {
		caseC := dir()
		resetDestination("")
		schedule := jobCall(caseC, "inspect", "", true)
		jobCall(caseC, "arm", schedule.Digest, true)
		worker := jobCommand(caseC, "watch", schedule.Digest)
		output, err := worker.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = worker.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if worker.ProcessState == nil {
				_ = worker.Process.Kill()
				_ = worker.Wait()
			}
		}()
		reader := bufio.NewScanner(output)
		next := func() core.DAVSyncJobStatus {
			t.Helper()
			var result core.DAVSyncJobStatus
			if !reader.Scan() || json.Unmarshal(reader.Bytes(), &result) != nil {
				t.Fatal("watcher did not write a valid scheduled receipt", reader.Err())
			}
			return result
		}
		first := next()
		if first.State.Runs != 1 || len(first.State.Last.Copied) != 2 {
			t.Fatal("first watch receipt", first)
		}
		mu.Lock()
		delete(rows, secondName)
		mu.Unlock()
		second := next()
		if second.State.Runs != 2 || len(second.State.Last.Copied) != 1 || second.State.Last.Copied[0].Name != secondName ||
			second.State.Started.Before(first.State.Next) {
			t.Fatal("second timed receipt", second)
		}
		jobCall(caseC, "pause", schedule.Digest, true)
		third := next()
		if third.State.Phase != "paused" || third.State.Runs != 2 {
			t.Fatal("running watcher did not respect pause", third)
		}
		if err := worker.Wait(); err == nil {
			t.Fatal("paused watcher was not stopped")
		}
	}
	// One review may explicitly fill both sides; the old mode never needed
	// these extra credentials and must not acquire them implicitly.
	between.Store(true)
	scope.Bidirectional = true
	call(syncPath+"/preview", scope, 424)
	putSlot(writer, "reverse-create", readSel)
	putSlot(reader, "reverse-read", writeSel)
	before = resetDestination("")
	mu.Lock()
	rows[backName] = item{backBytes, `"reverse-ready"`, false}
	mu.Unlock()
	splitViews.Store(true)
	call(syncPath+"/preview", scope, 412)
	splitViews.Store(false)
	if totalWrites() != before {
		t.Fatal("failed reviews wrote")
	}
	reviewPair := func() string {
		var out struct {
			ID   string
			Plan davsource.SyncPlan
		}
		if e := json.Unmarshal(call(syncPath+"/preview", scope, 200), &out); e != nil || !out.Plan.Bidirectional ||
			len(out.Plan.Missing) != 2 || len(out.Plan.ReverseMissing) != 1 || out.Plan.ReverseMissing[0].Name != backName ||
			len(out.Plan.Occupied) != 1 || out.Plan.Occupied[0] != existing {
			t.Fatalf("incorrect paired review: %+v %v", out, e)
		}
		return out.ID
	}
	checkPair := func(receipt davsource.SyncReceipt) {
		t.Helper()
		if receipt.State != "completed" || len(receipt.Copied) != 3 || receipt.Copied[0].ToSource ||
			receipt.Copied[1].ToSource || !receipt.Copied[2].ToSource || receipt.Copied[2].Name != backName ||
			receipt.Copied[2].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(backBytes))) {
			t.Fatalf("incorrect receipt: %+v", receipt)
		}
		leftMu.Lock()
		defer leftMu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		if leftBackContent != backBytes || rows[newName].content != sourceBytes || rows[secondName].content != secondBytes ||
			rows[existing].content != "do not replace" || puts-before != 2 {
			t.Fatal("wrong pair result, or existing file modified")
		}
	}
	stalePair := reviewPair()
	if e := os.Remove(filepath.Join(writer, from+".json")); e != nil {
		t.Fatal(e)
	}
	apply(stalePair, 424)
	if totalWrites() != before {
		t.Fatal("revoking one writer did not stop the whole reviewed transfer")
	}
	putSlot(writer, "reverse-create", readSel)
	pairID := reviewPair()
	checkPair(apply(pairID, 200))
	apply(pairID, 412)
	leftMu.Lock()
	if leftPuts != 1 {
		t.Fatal("reverse write count", leftPuts)
	}
	leftMu.Unlock()
	before = resetDestination("")
	leftMu.Lock()
	leftBackContent = ""
	leftMu.Unlock()
	job, _ = json.Marshal(map[string]any{"version": 1, "scope": scope, "intervalSeconds": 60})
	if e := os.WriteFile(jobPath, job, 0600); e != nil {
		t.Fatal(e)
	}
	pairJournal := dir()
	pairApproval := jobCall(pairJournal, "inspect", "", true)
	if pairApproval.Digest == reviewedJob.Digest || !pairApproval.Scope.Bidirectional {
		t.Fatal("mode missing from job approval")
	}
	jobCall(pairJournal, "arm", pairApproval.Digest, true)
	pairResult := jobCall(pairJournal, "tick", pairApproval.Digest, true)
	checkPair(pairResult.State.Last)
	if pairResult.State.Phase != "ready" || pairResult.State.Runs != 1 {
		t.Fatal("bidirectional scheduled receipt missing", pairResult)
	}

	treeMode.Store(true)
	scope.Recursive = true
	scope.Bidirectional = false
	nestedPath := "nested/" + nestedFile
	reviewTree := func(wantDirs, wantFiles int) string {
		var out struct {
			ID   string
			Plan davsource.SyncPlan
		}
		raw := call(syncPath+"/preview", scope, 200)
		if e := json.Unmarshal(raw, &out); e != nil || !out.Plan.Recursive || out.Plan.Bidirectional ||
			len(out.Plan.CreateDirectories) != wantDirs || len(out.Plan.Missing) != wantFiles ||
			wantFiles != 0 && out.Plan.Missing[0].Name != nestedPath {
			t.Fatalf("unexpected nested plan: %+v %v", out, e)
		}
		return out.ID
	}
	oldTree := reviewTree(2, 1)
	sourceRevision.Add(1)
	apply(oldTree, 412)
	mu.Lock()
	if mkdirs != 0 || nestedPuts != 0 {
		t.Fatal("changed nested plan wrote")
	}
	rejectEmpty = true
	mu.Unlock()
	partial := apply(reviewTree(2, 1), 409)
	if partial.State != "stopped" || !partial.FailedDirectory || partial.Failed != "nested/"+empty ||
		len(partial.CreatedDirectories) != 1 || partial.CreatedDirectories[0] != "nested" || len(partial.Copied) != 0 {
		t.Fatal("wrong partial directory receipt", partial)
	}
	mu.Lock()
	rejectEmpty = false
	mu.Unlock()
	proceed := reviewTree(1, 1)
	checkTree := func(r davsource.SyncReceipt) {
		t.Helper()
		if r.State != "completed" || len(r.CreatedDirectories) != 1 || r.CreatedDirectories[0] != "nested/"+empty ||
			len(r.Copied) != 1 || r.Copied[0].Name != nestedPath || r.Copied[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(nestedData))) {
			t.Fatal("wrong nested receipt", r)
		}
		mu.Lock()
		defer mu.Unlock()
		if treeDest[finish+"nested/"][nestedFile].content != nestedData || len(treeDest[finish+"nested/"+empty+"/"]) != 0 ||
			rows[existing].content != "do not replace" {
			t.Fatal("destination content failure")
		}
		if _, ok := treeDest[finish+"nested/"+empty+"/"]; !ok {
			t.Fatal("empty folder missing")
		}
	}
	checkTree(apply(proceed, 200))
	apply(proceed, 412)
	reviewTree(0, 0)
	mu.Lock()
	delete(treeDest[finish+"nested/"], nestedFile)
	delete(treeDest[finish+"nested/"], empty)
	delete(treeDest, finish+"nested/"+empty+"/")
	mu.Unlock()
	job, _ = json.Marshal(map[string]any{"version": 1, "scope": scope, "intervalSeconds": 60})
	if e := os.WriteFile(jobPath, job, 0600); e != nil {
		t.Fatal(e)
	}
	treeJournal := dir()
	treeApproval := jobCall(treeJournal, "inspect", "", true)
	if !treeApproval.Scope.Recursive || treeApproval.Digest == pairApproval.Digest {
		t.Fatal("recursive approval not pinned")
	}
	jobCall(treeJournal, "arm", treeApproval.Digest, true)
	out := jobCall(treeJournal, "tick", treeApproval.Digest, true)
	if out.State.Runs != 1 || out.State.Phase != "ready" {
		t.Fatal("recursive scheduled result", out)
	}
	checkTree(out.State.Last)

	scope.Bidirectional = true
	pairReview := func() string {
		var out struct {
			ID   string
			Plan davsource.SyncPlan
		}
		raw := call(syncPath+"/preview", scope, 200)
		if e := json.Unmarshal(raw, &out); e != nil || !out.Plan.Recursive || !out.Plan.Bidirectional ||
			len(out.Plan.Missing) != 1 || out.Plan.Missing[0].Name != nestedPath ||
			len(out.Plan.ReverseMissing) != 1 || out.Plan.ReverseMissing[0].Name != reverseFolder+"/"+reverseNestedFile ||
			len(out.Plan.ReverseDirectories) != 2 {
			t.Fatalf("wrong nested dual review: %+v %v", out, e)
		}
		return out.ID
	}
	mu.Lock()
	rows[reverseFolder] = item{directory: true}
	treeDest[finish+reverseFolder+"/"] = map[string]item{reverseNestedFile: {content: reverseNestedBytes, tag: `"right-only-tree"`}, reverseEmpty: {directory: true}}
	treeDest[finish+reverseFolder+"/"+reverseEmpty+"/"] = map[string]item{}
	delete(treeDest[finish+"nested/"], nestedFile)
	mu.Unlock()
	dual := pairReview()
	if e := os.Remove(filepath.Join(reader, to+".json")); e != nil {
		t.Fatal(e)
	}
	apply(dual, 424)
	leftMu.Lock()
	if len(leftTree) != 0 {
		t.Fatal("revoked reader wrote source directories")
	}
	leftMu.Unlock()
	mu.Lock()
	if _, exists := treeDest[finish+"nested/"][nestedFile]; exists {
		t.Fatal("revoked reader wrote target")
	}
	mu.Unlock()
	putSlot(reader, "reverse-read", writeSel)
	checkRecursivePair := func(r davsource.SyncReceipt) {
		t.Helper()
		if r.State != "completed" || len(r.CreatedToSource) != 2 || r.CreatedToSource[0] != reverseFolder || r.CreatedToSource[1] != reverseFolder+"/"+reverseEmpty ||
			len(r.Copied) != 2 || r.Copied[0].ToSource || !r.Copied[1].ToSource || r.Copied[1].Name != reverseFolder+"/"+reverseNestedFile {
			t.Fatal("incorrect nested dual receipt", r)
		}
		leftMu.Lock()
		defer leftMu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		if leftTree[start+reverseFolder+"/"][reverseNestedFile].content != reverseNestedBytes ||
			treeDest[finish+"nested/"][nestedFile].content != nestedData || rows[existing].content != "do not replace" {
			t.Fatal("nested dual wrote incorrect bytes")
		}
		if _, ok := leftTree[start+reverseFolder+"/"+reverseEmpty+"/"]; !ok {
			t.Fatal("reverse empty directory missing")
		}
	}
	dual = pairReview()
	checkRecursivePair(apply(dual, 200))
	apply(dual, 412)
	leftMu.Lock()
	clear(leftTree)
	leftMu.Unlock()
	mu.Lock()
	delete(treeDest[finish+"nested/"], nestedFile)
	mu.Unlock()
	job, _ = json.Marshal(map[string]any{"version": 1, "scope": scope, "intervalSeconds": 60})
	if e := os.WriteFile(jobPath, job, 0600); e != nil {
		t.Fatal(e)
	}
	dualJournal := dir()
	dualApproval := jobCall(dualJournal, "inspect", "", true)
	if !dualApproval.Scope.Recursive || !dualApproval.Scope.Bidirectional || dualApproval.Digest == treeApproval.Digest {
		t.Fatal("nested dual approval not isolated")
	}
	jobCall(dualJournal, "arm", dualApproval.Digest, true)
	performed := jobCall(dualJournal, "tick", dualApproval.Digest, true)
	if performed.State.Runs != 1 {
		t.Fatal("nested dual schedule not executed", performed)
	}
	checkRecursivePair(performed.State.Last)

	// Real management HTTPS: same-name originals may bear the same strong
	// ETag text across different servers even though the bytes are different.
	conflictMode.Store(true)
	mu.Lock()
	rows[existing] = item{"do not replace", `"original"`, false}
	mu.Unlock()
	scope.Recursive = false
	conflictScope := func(name, targetName, sourceName string) map[string]any {
		return map[string]any{
			"from": scope.From, "to": scope.To, "sourceFolder": scope.SourceFolder, "targetFolder": scope.TargetFolder,
			"bidirectional": true, "preserveConflict": true, "conflictName": name, "conflictIntoTarget": targetName, "conflictIntoSource": sourceName,
		}
	}
	intent := conflictScope(existing, rightCopy, leftCopy)
	call(syncPath+"/preview", conflictScope(existing, "KEEP.txt", leftCopy), 400)
	reviewConflict := func(forward int) string {
		var out struct {
			ID   string
			Plan davsource.SyncPlan
		}
		if raw := call(syncPath+"/preview", intent, 200); json.Unmarshal(raw, &out) != nil || out.ID == "" ||
			len(out.Plan.Missing) != forward || len(out.Plan.ReverseMissing) != 1 ||
			forward == 1 && out.Plan.Missing[0].Name != rightCopy || out.Plan.ReverseMissing[0].Name != leftCopy ||
			!strings.Contains(string(raw), fmt.Sprintf("%x", sha256.Sum256([]byte("source existing")))) ||
			!strings.Contains(string(raw), fmt.Sprintf("%x", sha256.Sum256([]byte("do not replace")))) {
			t.Fatalf("conflict outcome was not reviewed: %s", raw)
		}
		return out.ID
	}
	conflictID := reviewConflict(1)
	leftMu.Lock()
	// Deliberately leave the tag unchanged in this fixture; the proof also
	// needs to reject changed bytes from a misbehaving origin.
	leftOriginal = "changed after the preview"
	leftMu.Unlock()
	apply(conflictID, 412)
	leftMu.Lock()
	leftOriginal = "source existing"
	if leftConflictCopy != "" {
		t.Fatal("stale conflict wrote to source")
	}
	leftMu.Unlock()
	mu.Lock()
	if _, exists := rows[rightCopy]; exists {
		t.Fatal("stale conflict wrote to target")
	}
	mu.Unlock()

	refuseConflictCopy.Store(true)
	conflictPartial := apply(reviewConflict(1), 409)
	if conflictPartial.State != "stopped" || len(conflictPartial.Copied) != 1 || conflictPartial.Copied[0].Name != rightCopy ||
		conflictPartial.Failed != leftCopy || !conflictPartial.FailedToSource {
		t.Fatal("partial conflict receipt did not distinguish verified side", conflictPartial)
	}
	mu.Lock()
	standingCopy := rows[rightCopy]
	rows[rightCopy] = item{"occupied by someone else", `"existing-different"`, false}
	mu.Unlock()
	call(syncPath+"/preview", intent, 422)
	mu.Lock()
	if rows[rightCopy].content != "occupied by someone else" {
		t.Fatal("different pre-existing name was rewritten")
	}
	rows[rightCopy] = standingCopy
	mu.Unlock()
	refuseConflictCopy.Store(false)
	conflictID = reviewConflict(0)
	complete := apply(conflictID, 200)
	if complete.State != "completed" || len(complete.Copied) != 1 || complete.Copied[0].Name != leftCopy || !complete.Copied[0].ToSource {
		t.Fatal("reconciled conflict receipt was wrong", complete)
	}
	apply(conflictID, 412)
	leftMu.Lock()
	if leftConflictCopy != "do not replace" || leftOriginal != "source existing" {
		t.Fatal("source conflict copy or original bytes incorrect")
	}
	leftMu.Unlock()
	mu.Lock()
	if rows[rightCopy].content != "source existing" || rows[existing].content != "do not replace" {
		t.Fatal("target conflict copy or original bytes incorrect")
	}
	mu.Unlock()
	var noWork struct {
		ID   string
		Plan davsource.SyncPlan
	}
	if raw := call(syncPath+"/preview", intent, 200); json.Unmarshal(raw, &noWork) != nil ||
		len(noWork.Plan.Missing)+len(noWork.Plan.ReverseMissing) != 0 || noWork.Plan.Conflict == nil {
		t.Fatalf("both existing matching copies should need no more writes: %s", raw)
	}

	// A batch has one owner preview and one confirmation, and a stale second
	// original must prevent writes for the first original as well.
	batchMode.Store(true)
	leftMu.Lock()
	leftConflictCopy = ""
	leftMu.Unlock()
	mu.Lock()
	delete(rows, rightCopy)
	rows[batchName] = item{batchRightBody, `"batch-original"`, false}
	mu.Unlock()
	batch := map[string]any{
		"from": scope.From, "to": scope.To, "sourceFolder": scope.SourceFolder, "targetFolder": scope.TargetFolder,
		"bidirectional": true, "preserveConflict": true,
	}
	pair := func(original, intoTarget, intoSource string) map[string]string {
		return map[string]string{"original": original, "intoTarget": intoTarget, "intoSource": intoSource}
	}
	batch["conflictBatch"] = []any{pair(existing, rightCopy, leftCopy), pair(batchName, rightCopy, batchLeftCopy)}
	call(syncPath+"/preview", batch, 400)
	batch["conflictBatch"] = nil
	call(syncPath+"/preview", batch, 400)
	batch["conflictBatch"] = []any{pair(existing, rightCopy, leftCopy)}
	call(syncPath+"/preview", batch, 400)
	batch["conflictBatch"] = []any{pair(existing, rightCopy, leftCopy), pair(batchName, "ＫＥＥＰ.txt", batchLeftCopy)}
	call(syncPath+"/preview", batch, 400)
	batch["conflictBatch"] = json.RawMessage(fmt.Sprintf(`[{"original":"%s","original":"%s","intoTarget":"%s","intoSource":"%s"},{"original":"%s","intoTarget":"%s","intoSource":"%s"}]`, existing, existing, rightCopy, leftCopy, batchName, batchRightCopy, batchLeftCopy))
	call(syncPath+"/preview", batch, 400)
	batch["conflictBatch"] = []any{pair(existing, rightCopy, leftCopy), pair(batchName, batchRightCopy, batchLeftCopy)}
	reviewBatch := func(forward, reverse int) string {
		t.Helper()
		var out struct {
			ID   string
			Plan struct {
				Missing, ReverseMissing []davsource.Entry
				Conflicts               []struct {
					Original, SourceSHA256, TargetSHA256 string
				}
			}
		}
		raw := call(syncPath+"/preview", batch, 200)
		hash := func(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }
		if json.Unmarshal(raw, &out) != nil || out.ID == "" || len(out.Plan.Conflicts) != 2 ||
			out.Plan.Conflicts[0].Original != existing || out.Plan.Conflicts[0].SourceSHA256 != hash("source existing") ||
			out.Plan.Conflicts[1].Original != batchName || out.Plan.Conflicts[1].TargetSHA256 != hash(batchRightBody) ||
			len(out.Plan.Missing) != forward || len(out.Plan.ReverseMissing) != reverse {
			t.Fatalf("invalid batch review: %s", raw)
		}
		return out.ID
	}
	batchID := reviewBatch(2, 2)
	leftMu.Lock()
	batchLeftOriginal = "changed second original with same tag"
	leftMu.Unlock()
	apply(batchID, 412)
	leftMu.Lock()
	batchLeftOriginal = batchLeftBody
	if leftConflictCopy != "" || batchCopy != "" {
		t.Fatal("invalid batch wrote to source")
	}
	leftMu.Unlock()
	mu.Lock()
	_, badFirst := rows[rightCopy]
	_, badSecond := rows[batchRightCopy]
	mu.Unlock()
	if badFirst || badSecond {
		t.Fatal("invalid batch wrote to target")
	}
	refuseConflictCopy.Store(true)
	partialBatch := apply(reviewBatch(2, 2), 409)
	if partialBatch.State != "stopped" || len(partialBatch.Copied) != 2 ||
		partialBatch.Copied[0].Name != rightCopy || partialBatch.Copied[1].Name != batchRightCopy ||
		partialBatch.Failed != leftCopy || !partialBatch.FailedToSource {
		t.Fatal("batch partial receipt wrong", partialBatch)
	}
	refuseConflictCopy.Store(false)
	batchID = reviewBatch(0, 2)
	completedBatch := apply(batchID, 200)
	if completedBatch.State != "completed" || len(completedBatch.Copied) != 2 ||
		completedBatch.Copied[0].Name != leftCopy || completedBatch.Copied[1].Name != batchLeftCopy ||
		!completedBatch.Copied[0].ToSource || !completedBatch.Copied[1].ToSource {
		t.Fatal("batch completion receipt wrong", completedBatch)
	}
	apply(batchID, 412)
	reviewBatch(0, 0)
	leftMu.Lock()
	if leftConflictCopy != "do not replace" || batchCopy != batchRightBody ||
		leftOriginal != "source existing" || batchLeftOriginal != batchLeftBody {
		t.Error("batch unexpectedly changed source original or copied wrong bytes")
	}
	leftMu.Unlock()
	mu.Lock()
	if rows[rightCopy].content != "source existing" || rows[batchRightCopy].content != batchLeftBody ||
		rows[existing].content != "do not replace" || rows[batchName].content != batchRightBody {
		t.Error("batch unexpectedly changed target original or copied wrong bytes")
	}
	mu.Unlock()

}
