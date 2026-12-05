package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/webdav"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeFilesDAVOwnerDownloadAndRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, false, false, false, false, false, false)
}

func TestNativeRegisteredFilesDAVOwnerDownloadAndRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, false, false, false, false, false)
}

func TestNativeAuthenticatedRegisteredFilesDAVAcrossRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, true, false, false, false, false)
}

func TestNativeWebDAVOwnerRegistrationAPIPreviewCommitAndRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, false, true, false, false, false)
}

func TestNativeWebDAVCatalogSwitchAndConsumersAfterRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, false, true, true, false, false)
}

func TestNativeWebDAVAuthenticatedCatalogKeepsEachCredentialAfterRestart(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, false, true, true, true, false)
}

func TestNativeRegisteredWebDAVOwnerWritesRenamesAndDeletesWithRecovery(t *testing.T) {
	testNativeFilesDAVOwnerDownloadAndRestart(t, true, false, false, false, false, true)
}

func testNativeFilesDAVOwnerDownloadAndRestart(t *testing.T, registered, authenticated, browserRegistry, catalogFlow, catalogAuth, writerEnabled bool) {
	t.Helper()
	const file = "审计 Q4.txt"
	const upstreamUsername = "archive-reader"
	const upstreamPassword = "synthetic archive password"
	const secondUsername = "second-archive-reader"
	const secondPassword = "different second archive fixture password"
	const rotatedPassword = "rotated second archive fixture password"
	const listPath = "/api/files/dav-source"
	const downloadPath = listPath + "/download"
	const registryPath = listPath + "/registry"
	known := []byte("independent bytes\x00\xff")
	nested := []byte("actual nested bytes\x01\xaa")
	const inner = "/archive/年度/Q4/"
	const treeRoot = "/archive/年度/"
	const emptyDir = treeRoot + "空 目录/"
	const nestedVersion = `"q4-reviewed-1"`
	const writerUser = "archive-writer"
	const writerPassword = "synthetic separate writer password"
	writerRoot := ""
	var writerHandler *webdav.Handler
	var writerHits, writerMoves, writerDeletes, writerPuts atomic.Int32
	var crossAttempts atomic.Int32
	var crossCreateRace, crossRevoke atomic.Bool
	const crossSource = "/archive/验证/待归档/"
	const crossTarget = "/archive/验证/历史 文件/"
	const browserFile = "浏览器 审计.bin"
	var revokeRestoreOnHead, fillRestoreAfterHead atomic.Bool
	var writerCredential string
	var recoveryDir string
	var writerMu sync.Mutex
	if writerEnabled {
		writerRoot = t.TempDir()
		recoveryDir = filepath.Join(t.TempDir(), "delete-recovery")
		if err := os.Mkdir(recoveryDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(writerRoot, "验证"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"待归档", "历史 文件"} {
			if err := os.Mkdir(filepath.Join(writerRoot, "验证", name), 0700); err != nil {
				t.Fatal(err)
			}
		}
		writerHandler = &webdav.Handler{Prefix: "/archive", FileSystem: webdav.Dir(writerRoot), LockSystem: webdav.NewMemLS()}
	}
	var mode, calls, treeChildLists atomic.Int32
	dav := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if writerHandler != nil && strings.HasPrefix(r.URL.Path, "/archive/验证/") {
			writerHits.Add(1)
			user, pass, ok := r.BasicAuth()
			browserRead := !ok && r.Header.Get("Authorization") == "" &&
				(r.Method == "PROPFIND" && (r.URL.Path == "/archive/验证/" || r.URL.Path == crossSource || r.URL.Path == crossTarget) ||
					r.Method == "GET" && (r.URL.Path == crossSource+browserFile || r.URL.Path == crossTarget+browserFile))
			if !browserRead && (!ok || user != writerUser || pass != writerPassword) {
				t.Error("write used incorrect upstream credentials")
				w.WriteHeader(403)
				return
			}
			writerMu.Lock()
			defer writerMu.Unlock()
			if r.Method == "HEAD" && revokeRestoreOnHead.Swap(false) {
				if err := os.Chmod(writerCredential, 0644); err != nil {
					t.Error("could not invalidate writer fixture", err)
				}
			}
			if r.Method == "HEAD" && fillRestoreAfterHead.Swap(false) {
				victim := filepath.Join(writerRoot, "验证", filepath.Base(r.URL.Path))
				f, e := os.OpenFile(victim, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					t.Error("could not stage a concurrently created file", e)
					w.WriteHeader(500)
					return
				}
				_, e = f.WriteString("winner of race")
				if e != nil || f.Close() != nil {
					t.Error("could not stage race bytes", e)
					w.WriteHeader(500)
					return
				}
				// The HEAD observed an empty path immediately before the
				// other writer created the file. PUT must see current state.
				w.WriteHeader(404)
				return
			}
			if r.Method == "PUT" {
				writerPuts.Add(1)
				if r.Header.Get("If-None-Match") != "*" {
					t.Error("missing conditional create")
					w.WriteHeader(400)
					return
				}
				if _, err := os.Stat(filepath.Join(writerRoot, "验证", filepath.Base(r.URL.Path))); !os.IsNotExist(err) {
					w.WriteHeader(412)
					return
				}
			}
			if r.Method == "DELETE" {
				writerDeletes.Add(1)
				victim := filepath.Join(writerRoot, "验证", filepath.Base(r.URL.Path))
				st, e := os.Stat(victim)
				if e != nil || !st.Mode().IsRegular() || r.Header.Get("If-Match") != fmt.Sprintf("\"%x%x\"", st.ModTime().UnixNano(), st.Size()) {
					w.WriteHeader(412)
					return
				}
				want, e := os.ReadFile(victim)
				if e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				records, e := os.ReadDir(recoveryDir)
				if e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				saved := false
				for _, record := range records {
					copyPath := filepath.Join(recoveryDir, record.Name(), "file")
					if got, e := os.ReadFile(copyPath); e == nil && bytes.Equal(got, want) {
						saved = true
						break
					}
				}
				if !saved {
					t.Error("DELETE arrived before recovery copy")
					w.WriteHeader(500)
					return
				}
			}
			if strings.HasPrefix(r.URL.Path, crossSource) && (r.Method == "MOVE" || r.Method == "GET") {
				if r.Method == "GET" {
					if !browserRead && crossRevoke.Swap(false) {
						if e := os.Chmod(writerCredential, 0644); e != nil {
							t.Error(e)
						}
					}
					writerHandler.ServeHTTP(w, r)
					return
				}
				crossAttempts.Add(1)
				name := filepath.Base(r.URL.Path)
				src := filepath.Join(writerRoot, "验证", "待归档", name)
				dst := filepath.Join(writerRoot, "验证", "历史 文件", name)
				st, err := os.Stat(src)
				dest, e := url.Parse(r.Header.Get("Destination"))
				if err != nil || e != nil || dest.Scheme != "https" || dest.Host != r.Host || dest.Path != crossTarget+name ||
					r.Header.Get("Overwrite") != "F" || r.Header.Get("If-Match") != fmt.Sprintf("\"%x%x\"", st.ModTime().UnixNano(), st.Size()) {
					w.WriteHeader(412)
					return
				}
				if crossCreateRace.Swap(false) {
					if e := os.WriteFile(dst, []byte("other writer"), 0600); e != nil {
						t.Error(e)
					}
				}
				if _, e := os.Lstat(dst); !os.IsNotExist(e) {
					w.WriteHeader(412)
					return
				}
				if e := os.Rename(src, dst); e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(201)
				return
			}
			if r.Method == "MOVE" {
				src := filepath.Join(writerRoot, "验证", filepath.Base(r.URL.Path))
				expected := httptest.NewRecorder()
				probe := r.Clone(r.Context())
				probe.Method = "HEAD"
				probe.Header = make(http.Header)
				writerHandler.ServeHTTP(expected, probe)
				destination, e := url.Parse(r.Header.Get("Destination"))
				if e != nil || destination.Scheme != "https" || destination.Host != r.Host ||
					destination.Path != "/archive/验证/改名"+strings.TrimPrefix(filepath.Base(r.URL.Path), "上传") ||
					expected.Header().Get("ETag") == "" || r.Header.Get("If-Match") != expected.Header().Get("ETag") || r.Header.Get("Overwrite") != "F" {
					w.WriteHeader(412)
					return
				}
				dst := filepath.Join(writerRoot, "验证", filepath.Base(destination.Path))
				if _, e := os.Lstat(dst); !os.IsNotExist(e) {
					w.WriteHeader(412)
					return
				}
				if e := os.Rename(src, dst); e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				writerMoves.Add(1)
				w.WriteHeader(201)
				return
			}
			writerHandler.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		user, pass, auth := r.BasicAuth()
		if (authenticated || catalogAuth) && (!auth || user != upstreamUsername || pass != upstreamPassword || mode.Load() == 3) {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, upstreamPassword) // Must not leak to the UI/CLI.
			return
		}
		if !authenticated && !catalogAuth && auth {
			t.Error("legacy unauthenticated source received credentials")
		}
		if mode.Load() == 1 {
			w.WriteHeader(503)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == inner+file:
			if tag := r.Header.Get("If-Match"); tag != "" {
				if tag != nestedVersion {
					t.Errorf("unexpected upstream version: %q", tag)
				}
				if mode.Load() == 4 {
					// A provider ignoring If-Match may still return different content.
					w.Header().Set("ETag", `"q4-changed"`)
					_, _ = w.Write([]byte("replacement should not be delivered"))
					return
				}
				w.Header().Set("ETag", nestedVersion)
			}
			w.Write(nested)
		case r.Method == "PROPFIND" && r.URL.Path == inner && r.Header.Get("Depth") == "0":
			davProcessQuotaFixture(w, r, 320, 780)
		case r.Method == "PROPFIND" && (r.URL.Path == treeRoot || r.URL.Path == emptyDir) && r.Header.Get("Depth") == "1":
			row := func(name string) string {
				return fmt.Sprintf(`<d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, (&url.URL{Path: name}).EscapedPath())
			}
			children := ""
			if r.URL.Path == treeRoot {
				children = row(inner) + row(emptyDir)
			}
			w.WriteHeader(207)
			fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`+row(r.URL.Path)+children+"</d:multistatus>")
		case r.Method == "PROPFIND" && r.URL.Path == inner && r.Header.Get("Depth") == "1":
			w.WriteHeader(207)
			one := r.URL.EscapedPath()
			two := (&url.URL{Path: inner + file}).EscapedPath()
			tag := nestedVersion
			if mode.Load() == 5 && treeChildLists.Add(1)%2 == 0 {
				tag = `"q4-list-changed"`
			}
			fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>%s</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, one, two, tag)
		case r.Method == "GET" && r.URL.Path == "/archive/"+file:
			if mode.Load() == 2 {
				w.Header().Set("Content-Length", fmt.Sprint(len(known)+8))
			}
			w.Write(known)
		case r.Method == "PROPFIND" && r.URL.Path == "/archive/" && r.Header.Get("Depth") == "1":
			w.WriteHeader(207)
			body := `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/archive/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/archive/%E5%AE%A1%E8%AE%A1%20Q4.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`
			if authenticated {
				extra := fmt.Sprintf(`<d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, (&url.URL{Path: treeRoot}).EscapedPath())
				body = strings.TrimSuffix(body, "</d:multistatus>") + extra + "</d:multistatus>"
			}
			if writerEnabled && os.Getenv("HAPPY_DAV_MOVE_BROWSER_WITNESS") == "1" {
				extra := fmt.Sprintf(`<d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, (&url.URL{Path: "/archive/验证/"}).EscapedPath())
				body = strings.TrimSuffix(body, "</d:multistatus>") + extra + "</d:multistatus>"
			}
			io.WriteString(w, body)
		default:
			t.Errorf("unexpected DAV request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer dav.Close()
	var second *httptest.Server
	var secondUnavailable, secondRotated, revokeWhileReading atomic.Bool
	secondReading := make(chan struct{}, 1)
	releaseSecond := make(chan struct{})
	var secondCalls atomic.Int32
	secondBytes := []byte("independent second source at same path\x03\xcc")
	if catalogFlow {
		second = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			secondCalls.Add(1)
			if catalogAuth {
				user, pass, valid := r.BasicAuth()
				expected := secondPassword
				if secondRotated.Load() {
					expected = rotatedPassword
				}
				if !valid || user != secondUsername || pass != expected {
					t.Error("B delivered with missing or another source's credential")
					w.WriteHeader(401)
					return
				}
			}

			if secondUnavailable.Load() {
				w.WriteHeader(503)
				return
			}
			if r.Method == "GET" && r.URL.Path == inner+file {
				if revokeWhileReading.Load() {
					select {
					case secondReading <- struct{}{}:
					case <-r.Context().Done():
						return
					}
					select {
					case <-releaseSecond:
					case <-r.Context().Done():
						return
					}
				}
				w.Write(secondBytes)
				return
			}
			if r.Method == "PROPFIND" && r.URL.Path == inner && r.Header.Get("Depth") == "0" {
				davProcessQuotaFixture(w, r, 900, 0)
				return
			}
			if r.Method == "PROPFIND" && r.URL.Path == inner && r.Header.Get("Depth") == "1" {
				w.WriteHeader(207)
				folder := r.URL.EscapedPath()
				child := (&url.URL{Path: inner + file}).EscapedPath()
				fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>%s</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, folder, child)
				return
			}
			t.Errorf("unknown second source request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
		}))
		defer second.Close()
	}
	var credential string
	if authenticated {
		private := filepath.Join(t.TempDir(), "private-credentials")
		if err := os.Mkdir(private, 0700); err != nil {
			t.Fatal(err)
		}
		credential = filepath.Join(private, "dav.json")
		raw, _ := json.Marshal(map[string]string{"endpoint": dav.URL + "/archive/", "caSHA256": fmt.Sprintf("%x", sha256.Sum256(dav.Certificate().Raw)), "username": upstreamUsername, "password": upstreamPassword})
		if err := os.WriteFile(credential, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ownerCA := reloadCA(t, 1)
	material, _ := ownerCA.material(t, 2, time.Now().Add(time.Hour))
	tlsInput, davCA := filepath.Join(dir, "tls.json"), filepath.Join(dir, "dav-ca.pem")
	sourcePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dav.Certificate().Raw})
	for p, raw := range map[string][]byte{tlsInput: material, davCA: sourcePEM} {
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned DAV fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	const password = "owned DAV fixture passphrase"
	p, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "dav-owner", DisplayName: "DAV owner"}, password)
	if err == nil {
		_, err = local.Execute(p.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ownerCA.cert)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	ln.Close()
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://localhost:" + port
	var credentialDir, slotB string
	if catalogAuth {
		credentialDir = filepath.Join(t.TempDir(), "profiles")
		if e := os.Mkdir(credentialDir, 0700); e != nil {
			t.Fatal(e)
		}
		registry, e := core.OpenNativeDAVRegistry(dir, port)
		if e != nil {
			t.Fatal(e)
		}
		for _, item := range []struct {
			provider   *httptest.Server
			user, pass string
		}{
			{dav, upstreamUsername, upstreamPassword}, {second, secondUsername, secondPassword},
		} {
			endpoint := item.provider.URL + "/archive/"
			raw := item.provider.Certificate().Raw
			entry, e := registry.Prepare(endpoint, item.provider.Certificate(), false)
			if e != nil {
				t.Fatal(e)
			}
			slot, e := registry.SourceID(entry)
			if e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(credentialDir, slot+".json")
			bytes, _ := json.Marshal(map[string]string{"endpoint": endpoint, "caSHA256": fmt.Sprintf("%x", sha256.Sum256(raw)), "username": item.user, "password": item.pass})
			if e := os.WriteFile(name, bytes, 0600); e != nil {
				t.Fatal(e)
			}
			if item.provider == second {
				slotB = name
			}
		}
	}
	if registered && !browserRegistry {
		var receipt bytes.Buffer
		args := []string{"--data=" + dir, "--listen=" + addr, "--collection=" + dav.URL + "/archive/", "--ca=" + davCA}
		if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
			cmd := exec.CommandContext(t.Context(), binary, append([]string{"dav-source-register"}, args...)...)
			cmd.Stdout, cmd.Stderr = &receipt, &receipt
			err = cmd.Run()
		} else {
			err = runDAVSourceRegister(args, &receipt)
		}
		if err != nil || receipt.String() != "dav-source registered; native restart required\n" || calls.Load() != 0 {
			t.Fatalf("offline registration: %q %v; upstream calls=%d", receipt.String(), err, calls.Load())
		}
		if err := os.Remove(davCA); err != nil {
			t.Fatal(err)
		}
	}
	if browserRegistry {
		if err := os.Remove(davCA); err != nil {
			t.Fatal(err)
		}
	}
	writerCredential = ""
	if writerEnabled {
		private := filepath.Join(t.TempDir(), "writer")
		if err := os.Mkdir(private, 0700); err != nil {
			t.Fatal(err)
		}
		writerCredential = filepath.Join(private, "writer.json")
		raw, e := json.Marshal(map[string]string{"endpoint": dav.URL + "/archive/", "caSHA256": fmt.Sprintf("%x", sha256.Sum256(dav.Certificate().Raw)), "username": writerUser, "password": writerPassword})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(writerCredential, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	runs := 2
	activeDir, activeTLSInput := dir, tlsInput
	if registered {
		runs = 4 // Two original starts, then restored opt-in and opt-out.
	}
	var previousRecoveryID string
	for run := 0; run < runs; run++ {
		if registered && run == 2 {
			activeDir = stageNativeFilesDAVBackup(t, dir)
			activeTLSInput = filepath.Join(activeDir, filepath.Base(tlsInput))
		}
		phase := fmt.Sprint(run)
		if registered {
			phase = [...]string{"registered-first-start", "restarted", "restored", "restored-opt-out"}[run]
		}
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			args := []string{"--data=" + activeDir, "--listen=" + addr, "--management-origin=" + origin, "--management-tls-input=" + activeTLSInput}
			if registered && run < 3 {
				if browserRegistry {
					args = append(args, "--files-dav-register-ui")
				} else {
					args = append(args, "--files-dav-registered")
				}
				if writerEnabled {
					args = append(args, "--files-dav-mkdir-credential="+writerCredential, "--files-dav-create-credential="+writerCredential, "--files-dav-rename-credential="+writerCredential, "--files-dav-delete-credential="+writerCredential, "--files-dav-delete-recovery-dir="+recoveryDir)
				}
				if authenticated {
					args = append(args, "--files-dav-credential="+credential)
				}
				if catalogAuth {
					args = append(args, "--files-dav-credential-dir="+credentialDir)
				}
			} else if !registered {
				args = append(args, "--files-dav-collection="+dav.URL+"/archive/", "--files-dav-ca="+davCA)
			}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
				cmd = exec.CommandContext(ctx, binary, args...)
			}
			log, err := os.Create(filepath.Join(t.TempDir(), "startup.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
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
				if t.Failed() {
					b, _ := os.ReadFile(log.Name())
					t.Log(string(b))
				}
			}()
			jar, _ := cookiejar.New(nil)
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, authority string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Jar: jar, Timeout: 3 * time.Second}
			start := time.Now()
			for {
				resp, e := client.Get(origin + "/api/auth/mode")
				if e == nil {
					resp.Body.Close()
					if resp.StatusCode == 200 {
						break
					}
				}
				if time.Since(start) > 8*time.Second {
					t.Fatalf("not ready: %v", e)
				}
				time.Sleep(25 * time.Millisecond)
			}
			stamp, ownerStamp := "", ""
			call := func(method, path string, body []byte, want int, requestedSource ...string) ([]byte, http.Header) {
				t.Helper()
				r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Origin", origin)
				if method == "POST" && path == listPath+"/write/create" {
					if len(requestedSource) != 1 {
						t.Fatal("upload requires metadata")
					}
					r.Header.Set("Content-Type", "application/octet-stream")
					r.Header.Set("X-Happy-DAV-Create", requestedSource[0])
					requestedSource = nil
				} else if body != nil {
					r.Header.Set("Content-Type", "application/json")
				}
				for _, id := range requestedSource {
					r.Header.Add("X-Happy-DAV-Source", id)
				}
				if stamp != "" {
					r.Header.Set("X-Happy-Session", stamp)
					r.Header.Set("X-Happy-Owner", ownerStamp)
				}
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				raw, e := io.ReadAll(res.Body)
				if e != nil || res.StatusCode != want {
					t.Fatalf("%s status=%d %q %v (want %d)", path, res.StatusCode, raw, e, want)
				}
				return raw, res.Header
			}
			before := calls.Load()
			call("GET", listPath, nil, 403)
			call("POST", listPath+"/quota", []byte(`{"folder":[]}`), 403)
			if writerEnabled {
				call("POST", listPath+"/write/rename", []byte(`{}`), 403)
				call("POST", listPath+"/write/recovery", []byte(`{}`), 403)
			}
			if browserRegistry && run < 3 {
				call("GET", registryPath, nil, 403)
				call("POST", registryPath+"/preview", []byte(`{"collection":"https://invalid.test:17443/","caPEM":"not a CA"}`), 403)
			}
			if calls.Load() != before {
				t.Fatal("anonymous request reached the source")
			}
			login, _ := json.Marshal(map[string]string{"username": "dav-owner", "password": password})
			call("POST", "/api/login", login, 200)
			raw, _ := call("GET", "/api/state", nil, 200)
			var state struct {
				SessionStamp string `json:"sessionStamp"`
				OwnerStamp   string `json:"ownerStamp"`
			}
			if json.Unmarshal(raw, &state) != nil || state.SessionStamp == "" {
				t.Fatal("no session stamp")
			}
			stamp, ownerStamp = state.SessionStamp, state.OwnerStamp
			if writerEnabled {
				const writePath = listPath + "/write"
				if run == 3 {
					call("GET", writePath, nil, 404)
					call("GET", writePath+"/create", nil, 404)
					call("GET", writePath+"/rename", nil, 404)
					call("GET", writePath+"/delete", nil, 404)
					call("POST", writePath+"/recovery", []byte(fmt.Sprintf(`{"backupId":%q,"download":true}`, previousRecoveryID)), 404)
					call("POST", writePath+"/recovery/restore", []byte(`{}`), 404)
				} else {
					previous := writerHits.Load()
					if previousRecoveryID != "" {
						old, _ := call("POST", writePath+"/recovery", []byte(fmt.Sprintf(`{"backupId":%q,"download":true}`, previousRecoveryID)), 200)
						if !bytes.Equal(old, []byte{byte(run - 1), 0xff, 0, 0x80, 10}) {
							t.Fatal("prior recovery not readable after restart")
						}
					}
					raw, _ := call("GET", writePath, nil, 200)
					var status struct {
						SourceID string `json:"sourceId"`
					}
					if json.Unmarshal(raw, &status) != nil || status.SourceID == "" || bytes.Contains(raw, []byte(writerPassword)) {
						t.Fatal("invalid write capability", string(raw))
					}
					// ZIP export and writer capabilities must coexist on the same
					// enrolled source, including after restart and cold restore.
					folder := []byte(`{"folder":["年度","Q4"]}`)
					_, readHeaders := call("POST", listPath+"/browse", folder, 200)
					if readHeaders.Get("X-Happy-DAV-Source") != status.SourceID {
						t.Fatal("reader and writer do not share the active registration")
					}
					packed, archiveHeaders := call("POST", listPath+"/snapshot", folder, 200, status.SourceID)
					zr, e := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
					if e != nil || archiveHeaders.Get("X-Happy-DAV-Source") != status.SourceID {
						t.Fatal("snapshot and writer do not share the active registration", e)
					}
					f, e := zr.Open("files/" + file)
					if e != nil {
						t.Fatal(e)
					}
					got, e := io.ReadAll(f)
					f.Close()
					if e != nil || !bytes.Equal(got, nested) {
						t.Fatal("snapshot contents alongside writer did not match", e)
					}
					name := fmt.Sprintf("项目 %d", run)
					body, _ := json.Marshal(map[string]any{"sourceId": status.SourceID, "folder": []string{"验证"}, "name": name, "confirm": true})
					call("POST", writePath+"/mkdir", body, 201)
					call("POST", writePath+"/mkdir", body, 409)
					if writerHits.Load() != previous+3 {
						t.Fatal("unexpected upstream write count")
					}
					if st, err := os.Stat(filepath.Join(writerRoot, "验证", name)); err != nil || !st.IsDir() {
						t.Fatal("native process did not create exact upstream directory", err)
					}
					raw, _ = call("GET", writePath+"/create", nil, 200)
					if !bytes.Contains(raw, []byte(status.SourceID)) || bytes.Contains(raw, []byte(writerPassword)) {
						t.Fatal("upload capability did not match the active source")
					}
					contents := []byte{byte(run), 0xff, 0, 0x80, 10}
					checksum := fmt.Sprintf("%x", sha256.Sum256(contents))
					name = fmt.Sprintf("上传 %d.bin", run)
					rawMeta, _ := json.Marshal(map[string]any{"sourceId": status.SourceID, "folder": []string{"验证"}, "name": name, "sha256": checksum, "confirm": true})
					encoded := base64.RawURLEncoding.EncodeToString(rawMeta)
					raw, _ = call("POST", writePath+"/create", contents, 201, encoded)
					if !bytes.Contains(raw, []byte(checksum)) {
						t.Fatal("receipt did not confirm the uploaded hash")
					}
					call("POST", writePath+"/create", contents, 409, encoded)
					if got, err := os.ReadFile(filepath.Join(writerRoot, "验证", name)); err != nil || !bytes.Equal(got, contents) || writerHits.Load() != previous+7 {
						t.Fatalf("upstream file or request count was incorrect: %v, %d", err, writerHits.Load()-previous)
					}
					call("GET", writePath+"/rename", nil, 200)
					old := filepath.Join(writerRoot, "验证", name)
					st, e := os.Stat(old)
					if e != nil {
						t.Fatal(e)
					}
					correct := fmt.Sprintf("\"%x%x\"", st.ModTime().UnixNano(), st.Size())
					newName := fmt.Sprintf("改名 %d.bin", run)
					input := map[string]any{"sourceId": status.SourceID, "folder": []string{"验证"}, "from": name, "to": newName, "ifMatch": "\"stale\"", "sha256": checksum, "confirm": true}
					request, _ := json.Marshal(input)
					previousMoves := writerMoves.Load()
					call("POST", writePath+"/rename", request, 412)
					if writerMoves.Load() != previousMoves {
						t.Fatal("stale version triggered mutation")
					}
					input["ifMatch"] = correct
					input["sha256"] = strings.Repeat("0", 64)
					request, _ = json.Marshal(input)
					call("POST", writePath+"/rename", request, 412)
					if writerMoves.Load() != previousMoves {
						t.Fatal("mismatched bytes triggered mutation")
					}
					input["sha256"] = checksum
					request, _ = json.Marshal(input)
					receipt, _ := call("POST", writePath+"/rename", request, 200)
					if !bytes.Contains(receipt, []byte(checksum)) || writerMoves.Load() != previousMoves+1 {
						t.Fatal("missing rename receipt")
					}
					if _, e := os.Stat(old); !os.IsNotExist(e) {
						t.Fatal("old filename did not disappear", e)
					}
					if got, e := os.ReadFile(filepath.Join(writerRoot, "验证", newName)); e != nil || !bytes.Equal(got, contents) {
						t.Fatal("rename bytes mismatch", e)
					}
					call("GET", writePath+"/delete", nil, 200)
					victim := filepath.Join(writerRoot, "验证", newName)
					st, e = os.Stat(victim)
					if e != nil {
						t.Fatal(e)
					}
					previousDeletes := writerDeletes.Load()
					deleteInput := map[string]any{"sourceId": status.SourceID, "folder": []string{"验证"}, "name": fmt.Sprintf("项目 %d", run), "ifMatch": "\"bad\"", "sha256": checksum, "confirm": true}
					request, _ = json.Marshal(deleteInput)
					call("POST", writePath+"/delete", request, 412)
					deleteInput["name"] = newName
					request, _ = json.Marshal(deleteInput)
					call("POST", writePath+"/delete", request, 412)
					if writerDeletes.Load() != previousDeletes {
						t.Fatal("stale file or directory reached DELETE")
					}
					deleteInput["ifMatch"] = fmt.Sprintf("\"%x%x\"", st.ModTime().UnixNano(), st.Size())
					request, _ = json.Marshal(deleteInput)
					raw, _ = call("POST", writePath+"/delete", request, 200)
					var deleted struct {
						Deleted  bool   `json:"deleted"`
						BackupID string `json:"backupId"`
						SHA256   string `json:"sha256"`
					}
					if json.Unmarshal(raw, &deleted) != nil || !deleted.Deleted || len(deleted.BackupID) != 64 || deleted.SHA256 != checksum || writerDeletes.Load() != previousDeletes+1 {
						t.Fatal("missing successful recovery receipt", string(raw))
					}
					if _, e := os.Stat(victim); !os.IsNotExist(e) {
						t.Fatal("deleted name still exists", e)
					}
					if found, e := os.ReadFile(filepath.Join(recoveryDir, deleted.BackupID, "file")); e != nil || !bytes.Equal(found, contents) {
						t.Fatal("recovery payload lost or changed", e)
					}
					beforeRecovery, beforeWriterRecovery := calls.Load(), writerHits.Load()
					path := writePath + "/recovery"
					previewBody := []byte(fmt.Sprintf(`{"backupId":%q,"download":false}`, deleted.BackupID))
					downloadBody := []byte(fmt.Sprintf(`{"backupId":%q,"download":true}`, deleted.BackupID))
					call("POST", path, []byte(`{"backupId":"../file","download":true}`), 400)
					call("POST", path, []byte(fmt.Sprintf(`{"backupId":%q,"download":null}`, deleted.BackupID)), 400)
					call("POST", path, []byte(fmt.Sprintf(`{"backupId":%q,"download":true,"download":false}`, deleted.BackupID)), 400)
					call("POST", path, []byte(fmt.Sprintf(`{"backupId":%q,"download":true}`, strings.Repeat("0", 64))), 404)
					ownerProof := ownerStamp
					ownerStamp = ""
					call("POST", path, downloadBody, 403)
					ownerStamp = ownerProof
					previewRaw, _ := call("POST", path, previewBody, 200)
					var preview struct {
						BackupID, SourceID, Name, SHA256 string
						Folder                           []string
						Bytes                            int
						CanRestore                       bool
					}
					if json.Unmarshal(previewRaw, &preview) != nil || preview.BackupID != deleted.BackupID ||
						preview.SourceID != status.SourceID || preview.Name != newName ||
						len(preview.Folder) != 1 || preview.Folder[0] != "验证" || preview.SHA256 != checksum || preview.Bytes != len(contents) || !preview.CanRestore {
						t.Fatal("recovery preview differs", string(previewRaw))
					}
					exported, header := call("POST", path, downloadBody, 200)
					if !bytes.Equal(exported, contents) || header.Get("X-Happy-SHA256") != checksum ||
						header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(header.Get("Content-Disposition"), "attachment;") {
						t.Fatal("invalid recovery attachment")
					}
					payload := filepath.Join(recoveryDir, deleted.BackupID, "file")
					if e := os.WriteFile(payload, []byte("changed"), 0600); e != nil {
						t.Fatal(e)
					}
					bad, hdr := call("POST", path, downloadBody, 404)
					if bytes.Contains(bad, []byte("changed")) || hdr.Get("Content-Disposition") != "" {
						t.Fatal("corrupt backup leaked")
					}
					if e := os.WriteFile(payload, contents, 0600); e != nil {
						t.Fatal(e)
					}
					record := filepath.Join(recoveryDir, deleted.BackupID, "record.json")
					originalRecord, e := os.ReadFile(record)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(record, append(append([]byte{}, originalRecord...), '\n'), 0600); e != nil {
						t.Fatal(e)
					}
					call("POST", path, previewBody, 404)
					if e = os.WriteFile(record, originalRecord, 0600); e != nil {
						t.Fatal(e)
					}
					if calls.Load() != beforeRecovery || writerHits.Load() != beforeWriterRecovery {
						t.Fatal("offline recovery contacted origin")
					}
					previousRecoveryID = deleted.BackupID

					restore := path + "/restore"
					restoreInput := map[string]any{
						"backupId": deleted.BackupID, "sourceId": status.SourceID,
						"sha256": checksum, "confirm": false,
					}
					body, _ = json.Marshal(restoreInput)
					call("POST", restore, body, 400)
					restoreInput["confirm"] = true
					restoreInput["sourceId"] = "dav-" + strings.Repeat("0", 32)
					body, _ = json.Marshal(restoreInput)
					call("POST", restore, body, 409)
					restoreInput["sourceId"] = status.SourceID
					restoreInput["sha256"] = strings.Repeat("0", 64)
					body, _ = json.Marshal(restoreInput)
					call("POST", restore, body, 409)
					if writerHits.Load() != beforeWriterRecovery {
						t.Fatal("unreviewed restore contacted origin")
					}
					restoreInput["sha256"] = checksum
					body, _ = json.Marshal(restoreInput)
					beforeRestorePuts := writerPuts.Load()
					revokeRestoreOnHead.Store(true)
					call("POST", restore, body, 409)
					if revokeRestoreOnHead.Load() || writerPuts.Load() != beforeRestorePuts {
						t.Fatal("revoked credential reached PUT")
					}
					if e := os.Chmod(writerCredential, 0600); e != nil {
						t.Fatal(e)
					}
					fillRestoreAfterHead.Store(true)
					call("POST", restore, body, 409)
					if winner, e := os.ReadFile(victim); e != nil || string(winner) != "winner of race" ||
						writerPuts.Load() != beforeRestorePuts+1 || fillRestoreAfterHead.Load() {
						t.Fatal("restore did not preserve the concurrently created file", e)
					}
					if e := os.Remove(victim); e != nil {
						t.Fatal(e)
					}
					restoreReceipt, _ := call("POST", restore, body, 201)
					if writerPuts.Load() != beforeRestorePuts+2 {
						t.Fatal("restore did not dispatch exactly one PUT")
					}
					var restored struct {
						Restored         bool
						BackupID, SHA256 string
					}
					if json.Unmarshal(restoreReceipt, &restored) != nil || !restored.Restored ||
						restored.BackupID != deleted.BackupID || restored.SHA256 != checksum {
						t.Fatal("invalid restore receipt", string(restoreReceipt))
					}
					if got, e := os.ReadFile(victim); e != nil || !bytes.Equal(got, contents) {
						t.Fatal("original pathname bytes not restored", e)
					}
					if e := os.WriteFile(victim, []byte("newer version"), 0600); e != nil {
						t.Fatal(e)
					}
					call("POST", restore, body, 409)
					if later, e := os.ReadFile(victim); e != nil || string(later) != "newer version" {
						t.Fatal("restore overwrote a recreated file", e)
					}
					if retained, e := os.ReadFile(payload); e != nil || !bytes.Equal(retained, contents) {
						t.Fatal("restoration consumed the recovery copy", e)
					}

					beforeNamed := writerHits.Load()
					for _, invalid := range []any{nil, "", newName, strings.ToUpper(newName), "../复本.bin", "%2F.bin", "复本.bin."} {
						restoreInput["copyName"] = invalid
						namedBody, _ := json.Marshal(restoreInput)
						call("POST", restore, namedBody, 400)
					}
					if writerHits.Load() != beforeNamed {
						t.Fatal("invalid restore-copy name reached the remote source")
					}
					collidingCopy := fmt.Sprintf("并发 副本 %d.bin", run)
					restoreInput["copyName"] = collidingCopy
					collisionBody, _ := json.Marshal(restoreInput)
					collisionPuts := writerPuts.Load()
					fillRestoreAfterHead.Store(true)
					call("POST", restore, collisionBody, 409)
					if got, e := os.ReadFile(filepath.Join(writerRoot, "验证", collidingCopy)); e != nil || string(got) != "winner of race" ||
						writerPuts.Load() != collisionPuts+1 || fillRestoreAfterHead.Load() {
						t.Fatal("restore-copy overwrote a concurrent writer", e)
					}
					copyName := fmt.Sprintf("恢复 副本 %d.bin", run)
					restoreInput["copyName"] = copyName
					namedBody, _ := json.Marshal(restoreInput)
					beforeNamedPuts := writerPuts.Load()
					namedReceipt, _ := call("POST", restore, namedBody, 201)
					var copyReceipt struct {
						Restored                   bool
						BackupID, SHA256, CopyName string
					}
					if json.Unmarshal(namedReceipt, &copyReceipt) != nil || !copyReceipt.Restored ||
						copyReceipt.BackupID != deleted.BackupID || copyReceipt.SHA256 != checksum || copyReceipt.CopyName != copyName ||
						writerPuts.Load() != beforeNamedPuts+1 {
						t.Fatal("invalid restore-copy receipt or effect", string(namedReceipt))
					}
					copyPath := filepath.Join(writerRoot, "验证", copyName)
					if got, e := os.ReadFile(copyPath); e != nil || !bytes.Equal(got, contents) {
						t.Fatal("verified copy did not reach the selected sibling", e)
					}
					call("POST", restore, namedBody, 409)
					if writerPuts.Load() != beforeNamedPuts+1 {
						t.Fatal("duplicate restore-copy request overwrote the restored copy")
					}
					if got, e := os.ReadFile(victim); e != nil || string(got) != "newer version" {
						t.Fatal("restore-copy touched the newer original", e)
					}
					if retained, e := os.ReadFile(payload); e != nil || !bytes.Equal(retained, contents) {
						t.Fatal("restore-copy changed the recovery backup", e)
					}

					moveName := fmt.Sprintf("归档 %d.bin", run)
					sourceFile := filepath.Join(writerRoot, "验证", "待归档", moveName)
					targetFile := filepath.Join(writerRoot, "验证", "历史 文件", moveName)
					if e := os.WriteFile(sourceFile, contents, 0600); e != nil {
						t.Fatal(e)
					}
					sourceStat, e := os.Stat(sourceFile)
					if e != nil {
						t.Fatal(e)
					}
					move := map[string]any{"sourceId": status.SourceID, "folder": []string{"验证", "待归档"}, "from": moveName, "to": moveName,
						"sha256": checksum, "ifMatch": fmt.Sprintf("\"%x%x\"", sourceStat.ModTime().UnixNano(), sourceStat.Size()), "confirm": true}
					sendMove := func(destination any, expectedStatus int) {
						t.Helper()
						move["destinationFolder"] = destination
						body, _ := json.Marshal(move)
						call("POST", writePath+"/rename", body, expectedStatus)
					}
					targetFolder := []string{"验证", "历史 文件"}
					attempts := crossAttempts.Load()
					beforeInvalid := writerHits.Load()
					for _, invalid := range []any{nil, "验证/历史 文件", []string{".."}, []string{"%2F"}, []string{"验证", "历史 文件."}} {
						sendMove(invalid, 400)
					}
					if writerHits.Load() != beforeInvalid {
						t.Fatal("invalid move contacted provider")
					}
					t.Cleanup(func() { _ = os.Chmod(writerCredential, 0600) })
					crossRevoke.Store(true)
					sendMove(targetFolder, 409)
					if crossRevoke.Load() || crossAttempts.Load() != attempts {
						t.Fatal("revoked writer reached MOVE")
					}
					if e := os.Chmod(writerCredential, 0600); e != nil {
						t.Fatal(e)
					}
					crossCreateRace.Store(true)
					sendMove(targetFolder, 409)
					if got, e := os.ReadFile(targetFile); e != nil || string(got) != "other writer" || crossAttempts.Load() != attempts+1 {
						t.Fatal("concurrent destination was not preserved", e)
					}
					sendMove(targetFolder, 409)
					if got, e := os.ReadFile(sourceFile); e != nil || !bytes.Equal(got, contents) || crossAttempts.Load() != attempts+1 {
						t.Fatal("existing destination reached MOVE or original changed", e)
					}
					if e := os.Remove(targetFile); e != nil {
						t.Fatal(e)
					}
					sendMove(targetFolder, 200)
					if got, e := os.ReadFile(targetFile); e != nil || !bytes.Equal(got, contents) || crossAttempts.Load() != attempts+2 {
						t.Fatal("cross-folder receipt did not match exact bytes", e)
					}
					if _, e := os.Stat(sourceFile); !os.IsNotExist(e) {
						t.Fatal("original path still exists", e)
					}
					if run == 0 && os.Getenv("HAPPY_DAV_MOVE_BROWSER_WITNESS") == "1" {
						caPath := filepath.Join(t.TempDir(), "owned-browser-ca.pem")
						if e := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ownerCA.der}), 0600); e != nil {
							t.Fatal(e)
						}
						from := filepath.Join(writerRoot, "验证", "待归档", browserFile)
						to := filepath.Join(writerRoot, "验证", "历史 文件", browserFile)
						if e := os.WriteFile(from, contents, 0600); e != nil {
							t.Fatal(e)
						}
						browser := exec.CommandContext(ctx, "python3", "../../scripts/interop/webdav-move/browser.py", origin, caPath, browserFile)
						proof, e := browser.CombinedOutput()
						if e != nil || !bytes.Contains(proof, []byte("CHROMIUM-TRUSTED-WEBDAV-MOVE-PASS")) {
							t.Fatalf("owned browser move witness: %v %s", e, proof)
						}
						t.Log(strings.TrimSpace(string(proof)))
						if got, e := os.ReadFile(to); e != nil || !bytes.Equal(got, contents) || crossAttempts.Load() != attempts+3 {
							t.Fatal("browser move did not preserve bytes", e)
						}
						if _, e := os.Stat(from); !os.IsNotExist(e) {
							t.Fatal("browser move did not remove old path", e)
						}
					}
					if run == 0 && os.Getenv("HAPPY_DAV_COPY_BROWSER_WITNESS") == "1" {
						caPath := filepath.Join(t.TempDir(), "owned-browser-ca.pem")
						if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ownerCA.der}), 0600); err != nil {
							t.Fatal(err)
						}
						const browserCopy = "浏览器 恢复副本.bin"
						browser := exec.CommandContext(ctx, "python3", "../../scripts/interop/webdav-recovery-copy/browser.py", origin, caPath, deleted.BackupID, browserCopy)
						proof, err := browser.CombinedOutput()
						if err != nil || !bytes.Contains(proof, []byte("CHROMIUM-TRUSTED-WEBDAV-RESTORE-AS-COPY-PASS")) {
							t.Fatalf("owned browser recovery witness: %v %s", err, proof)
						}
						t.Log(strings.TrimSpace(string(proof)))
						if copied, e := os.ReadFile(filepath.Join(writerRoot, "验证", browserCopy)); e != nil || !bytes.Equal(copied, contents) {
							t.Fatal("browser restored incorrect bytes", e)
						}
						if original, e := os.ReadFile(victim); e != nil || string(original) != "newer version" {
							t.Fatal("browser restore changed the original", e)
						}
					}

				}
			}
			if browserRegistry && run < 3 {
				previous := calls.Load()
				current, _ := call("GET", registryPath, nil, 200)
				if run == 0 {
					if !bytes.Contains(current, []byte(`"configured":false`)) {
						t.Fatal("fresh registry not empty")
					}
					call("GET", listPath, nil, 404)
					bad, _ := json.Marshal(map[string]any{"collection": "https://8.8.8.8:18443/archive/", "caPEM": string(sourcePEM), "privateLan": true})
					call("POST", registryPath+"/preview", bad, 400)
					input, _ := json.Marshal(map[string]any{"collection": dav.URL + "/archive/", "caPEM": string(sourcePEM)})
					draft, _ := call("POST", registryPath+"/preview", input, 200)
					var review struct{ ID, Collection, CASHA256 string }
					if json.Unmarshal(draft, &review) != nil || review.ID == "" || review.Collection != dav.URL+"/archive/" ||
						review.CASHA256 != fmt.Sprintf("%x", sha256.Sum256(dav.Certificate().Raw)) || calls.Load() != previous {
						t.Fatal("preview did not bind exact source or contacted provider")
					}
					no, _ := json.Marshal(map[string]any{"planId": review.ID, "confirm": false})
					call("POST", registryPath+"/commit", no, 400)
					duplicate := []byte(fmt.Sprintf(`{"planId":%q,"confirm":false,"confirm":true}`, review.ID))
					call("POST", registryPath+"/commit", duplicate, 400)
					if _, err := os.Stat(filepath.Join(dir, davSourceRegistrationFile)); !os.IsNotExist(err) {
						t.Fatal("unconfirmed registration wrote file")
					}
					yes, _ := json.Marshal(map[string]any{"planId": review.ID, "confirm": true})
					call("POST", registryPath+"/commit", yes, 200)
					call("POST", registryPath+"/commit", yes, 409)
					current, _ = call("GET", registryPath, nil, 200)
				}
				activeURL := dav.URL
				if catalogFlow && run > 0 {
					activeURL = second.URL
				}
				if !bytes.Contains(current, []byte(`"configured":true`)) || !bytes.Contains(current, []byte(activeURL+"/archive/")) || calls.Load() != previous {
					t.Fatal("configured status lost or registry contacted source")
				}
			}
			if registered && run == 3 {
				before := calls.Load()
				raw, _ := call("GET", listPath, nil, 404)
				if !bytes.Contains(raw, []byte("dav_source_not_configured")) || calls.Load() != before {
					t.Fatal("opt-out used the persistent registration")
				}
				return
			}
			if catalogFlow {
				catalogPath := registryPath + "/catalog"
				type view struct {
					Active   string                            `json:"active"`
					Revision uint64                            `json:"revision"`
					Sources  []struct{ ID, Collection string } `json:"sources"`
				}
				check := func() view {
					t.Helper()
					raw, _ := call("GET", catalogPath, nil, 200)
					var snapshot view
					if json.Unmarshal(raw, &snapshot) != nil || snapshot.Active == "" {
						t.Fatalf("invalid catalog %s", raw)
					}
					return snapshot
				}
				expected := check()
				if run == 0 {
					if len(expected.Sources) != 1 {
						t.Fatal("legacy first source not projected")
					}
					body, _ := json.Marshal(map[string]any{"folder": []string{"年度", "Q4"}, "name": file})
					original, _ := call("POST", downloadPath, body, 200)
					if !bytes.Equal(original, nested) {
						t.Fatal("first source did not give A bytes")
					}
					changed := func(v any) {
						t.Helper()
						draft, _ := json.Marshal(v)
						review, _ := call("POST", catalogPath+"/preview", draft, 200)
						var approval struct{ ID string }
						if json.Unmarshal(review, &approval) != nil || approval.ID == "" {
							t.Fatal("no catalog approval", string(review))
						}
						confirm, _ := json.Marshal(map[string]any{"planId": approval.ID, "confirm": true})
						call("POST", catalogPath+"/commit", confirm, 200)
						call("POST", catalogPath+"/commit", confirm, 409)
					}
					certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Certificate().Raw})
					changed(map[string]any{"operation": "add", "collection": second.URL + "/archive/", "caPEM": string(certificate), "privateLan": false})
					added := check()
					if added.Active != expected.Active || len(added.Sources) != 2 || added.Revision != 1 {
						t.Fatal("adding moved active source", added)
					}
					var target string
					for _, src := range added.Sources {
						if src.ID != added.Active {
							target = src.ID
						}
					}
					if catalogAuth {
						actual, e := os.ReadFile(slotB)
						if e != nil {
							t.Fatal(e)
						}
						bad := bytes.Replace(actual, []byte(second.URL+"/archive/"), []byte(dav.URL+"/archive/"), 1)
						if e := os.WriteFile(slotB, bad, 0600); e != nil {
							t.Fatal(e)
						}
						picked, _ := json.Marshal(map[string]string{"operation": "select", "sourceId": target})
						raw, _ := call("POST", catalogPath+"/preview", picked, 200)
						var p struct{ ID string }
						if json.Unmarshal(raw, &p) != nil || p.ID == "" {
							t.Fatal("invalid confirmation state", string(raw))
						}
						ok, _ := json.Marshal(map[string]any{"planId": p.ID, "confirm": true})
						refused, _ := call("POST", catalogPath+"/commit", ok, 409)
						if !bytes.Contains(refused, []byte("dav_catalog_credentials")) || check().Active != added.Active {
							t.Fatal("incorrect slot changed active source", string(refused))
						}
						if e := os.WriteFile(slotB, actual, 0600); e != nil {
							t.Fatal(e)
						}
					}
					changed(map[string]string{"operation": "select", "sourceId": target})
					expected = check()
				}
				if len(expected.Sources) != 2 || expected.Revision != 2 {
					t.Fatal("lost v2 catalog", expected)
				}
				if !slices.ContainsFunc(expected.Sources, func(src struct{ ID, Collection string }) bool {
					return src.ID == expected.Active && src.Collection == second.URL+"/archive/"
				}) {
					t.Fatal("wrong source active", expected)
				}
				firstHits := calls.Load()
				selected, _ := json.Marshal(map[string]any{"folder": []string{"年度", "Q4"}, "name": file})
				secondUnavailable.Store(true)
				call("POST", downloadPath, selected, 503)
				secondUnavailable.Store(false)
				bytesB, headers := call("POST", downloadPath, selected, 200)
				if !bytes.Equal(bytesB, secondBytes) || headers.Get("X-Happy-DAV-Source") != expected.Active || calls.Load() != firstHits {
					t.Fatal("managed consumer selected another source or returned wrong bytes")
				}
				if catalogAuth && run == 0 {
					original, e := os.ReadFile(slotB)
					if e != nil {
						t.Fatal(e)
					}
					put := func(data []byte, mode os.FileMode) {
						t.Helper()
						temp, e := os.CreateTemp(credentialDir, "replace-")
						if e != nil {
							t.Fatal(e)
						}
						tmp := temp.Name()
						defer os.Remove(tmp)
						_, e = temp.Write(data)
						closeErr := temp.Close()
						if e != nil || closeErr != nil {
							t.Fatal(e, closeErr)
						}
						if e = os.Chmod(tmp, mode); e != nil {
							t.Fatal(e)
						}
						if e = os.Rename(tmp, slotB); e != nil {
							t.Fatal(e)
						}
					}
					defer func() {
						revokeWhileReading.Store(false)
						put(original, 0600)
						secondRotated.Store(false)
					}()
					before := secondCalls.Load()
					assertBlocked := func(method, path string, body []byte) {
						t.Helper()
						raw, headers := call(method, path, body, http.StatusFailedDependency, expected.Active)
						if !bytes.Contains(raw, []byte("dav_source_access_denied")) || bytes.Contains(raw, []byte(secondPassword)) ||
							headers.Get("Content-Disposition") != "" || secondCalls.Load() != before || calls.Load() != firstHits {
							t.Fatal("withdrawn credential leaked or reached an upstream", string(raw))
						}
					}
					if e := os.Remove(slotB); e != nil {
						t.Fatal(e)
					}
					assertBlocked("POST", downloadPath, selected)
					assertBlocked("POST", listPath+"/browse", []byte(`{"folder":["年度","Q4"]}`))
					assertBlocked("POST", listPath+"/quota", []byte(`{"folder":["年度","Q4"]}`))
					bad := bytes.Replace(original, []byte(second.URL), []byte(dav.URL), 1)
					put(bad, 0600)
					assertBlocked("GET", listPath, nil)
					put(original, 0644)
					assertBlocked("POST", downloadPath, selected)
					updated := bytes.Replace(original, []byte(secondPassword), []byte(rotatedPassword), 1)
					put(updated, 0600)
					secondRotated.Store(true)
					raw, _ := call("POST", downloadPath, selected, 200, expected.Active)
					if !bytes.Equal(raw, secondBytes) || secondCalls.Load() != before+1 || calls.Load() != firstHits {
						t.Fatal("same process did not use the rotated credential for exact bytes")
					}
					revokeWhileReading.Store(true)
					revoked := make(chan error, 1)
					go func() {
						select {
						case <-secondReading:
							revoked <- os.Remove(slotB)
						case <-ctx.Done():
							revoked <- ctx.Err()
						}
						close(releaseSecond)
					}()
					raw, headers = call("POST", downloadPath, selected, http.StatusFailedDependency, expected.Active)
					if e := <-revoked; e != nil || !bytes.Contains(raw, []byte("dav_source_access_denied")) ||
						bytes.Contains(raw, secondBytes) || headers.Get("Content-Disposition") != "" ||
						secondCalls.Load() != before+2 || calls.Load() != firstHits {
						t.Fatal("revoked in-flight request published protected bytes", e)
					}
					revokeWhileReading.Store(false)
					put(original, 0600)
					secondRotated.Store(false)
					after, _ := call("POST", downloadPath, selected, 200, expected.Active)
					if !bytes.Equal(after, secondBytes) || check().Active != expected.Active ||
						secondCalls.Load() != before+3 || calls.Load() != firstHits {
						t.Fatal("valid reinstatement changed source or did not recover")
					}
				}
				exportDir := filepath.Join(t.TempDir(), "export")
				if e := os.Mkdir(exportDir, 0700); e != nil {
					t.Fatal(e)
				}
				saved := filepath.Join(exportDir, "native")
				cli := []string{"--registered-data=" + activeDir, "--listen=" + addr, "--folder=年度/Q4", "--file=" + file, "--output=" + saved, "--sha256=" + fmt.Sprintf("%x", sha256.Sum256(secondBytes))}
				if catalogAuth {
					cli = append(cli, "--credential-dir="+credentialDir)
					snapshot, e := os.ReadFile(filepath.Join(activeDir, davSourceRegistrationFile))
					if e != nil || bytes.Contains(snapshot, []byte(secondPassword)) || bytes.Contains(snapshot, []byte(upstreamPassword)) {
						t.Fatal("registry leaked source credentials", e)
					}
				}
				var receipt bytes.Buffer
				if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
					command := exec.CommandContext(ctx, binary, append([]string{"dav-source-fetch"}, cli...)...)
					command.Stdout, command.Stderr = &receipt, &receipt
					err = command.Run()
				} else {
					err = runDAVSourceFetch(ctx, cli, &receipt)
				}
				if err != nil {
					t.Fatal("CLI did not select B", receipt.String(), err)
				}
				got, err := os.ReadFile(saved)
				if err != nil || !bytes.Equal(got, secondBytes) || calls.Load() != firstHits {
					t.Fatal("CLI wrong source or bytes", err)
				}
				explicitID := ""
				for _, src := range expected.Sources {
					if src.ID != expected.Active && src.Collection == dav.URL+"/archive/" {
						explicitID = src.ID
					}
				}
				if explicitID == "" {
					t.Fatal("first source missing")
				}
				catalogFile := filepath.Join(activeDir, davSourceRegistrationFile)
				privateBefore, err := os.ReadFile(catalogFile)
				if err != nil {
					t.Fatal(err)
				}
				cliBase := []string{"--registered-data=" + activeDir, "--listen=" + addr, "--folder=年度/Q4"}
				if catalogAuth {
					cliBase = append(cliBase, "--credential-dir="+credentialDir)
				}
				invoke := func(cmd string, flags []string) (string, error) {
					t.Helper()
					var output bytes.Buffer
					if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
						proc := exec.CommandContext(ctx, binary, append([]string{cmd}, flags...)...)
						proc.Stdout, proc.Stderr = &output, &output
						e := proc.Run()
						return output.String(), e
					}
					var e error
					switch cmd {
					case "dav-source-list":
						e = runDAVSourceList(ctx, flags, &output)
					case "dav-source-quota":
						e = runDAVSourceQuota(ctx, flags, &output)
					default:
						e = runDAVSourceFetch(ctx, flags, &output)
					}
					return output.String(), e
				}
				approvedQuota := []byte(`{"folder":["年度","Q4"]}`)
				firstHTTPQuota, secondHTTPQuota := calls.Load(), secondCalls.Load()
				call("POST", listPath+"/quota", approvedQuota, 409, "dav-00000000000000000000000000000000")
				call("POST", listPath+"/quota", approvedQuota, 409, expected.Active, expected.Active)
				if calls.Load() != firstHTTPQuota || secondCalls.Load() != secondHTTPQuota {
					t.Fatal("stale or duplicate quota source stamp contacted a provider")
				}
				browserQuota, quotaHeaders := call("POST", listPath+"/quota", approvedQuota, 200, expected.Active)
				if strings.TrimSpace(string(browserQuota)) != `{"usedBytes":"900","availableBytes":"0"}` ||
					quotaHeaders.Get("X-Happy-DAV-Source") != expected.Active || calls.Load() != firstHTTPQuota ||
					secondCalls.Load() != secondHTTPQuota+1 {
					t.Fatalf("Files quota response was rounded or came from another source: %q", browserQuota)
				}
				call("POST", listPath+"/quota", []byte(`{"folder":[".."]}`), 400)
				if calls.Load() != firstHTTPQuota || secondCalls.Load() != secondHTTPQuota+1 {
					t.Fatal("invalid Files quota folder reached provider")
				}
				firstQuota, secondQuota := calls.Load(), secondCalls.Load()
				quota, err := invoke("dav-source-quota", slices.Clone(cliBase))
				if err != nil || strings.TrimSpace(quota) != `{"usedBytes":900,"availableBytes":0}` ||
					calls.Load() != firstQuota || secondCalls.Load() != secondQuota+1 {
					t.Fatalf("default B quota contacted the wrong source: %q %v", quota, err)
				}
				secondUnavailable.Store(true)
				quota, err = invoke("dav-source-quota", append(slices.Clone(cliBase), "--source-id="+explicitID))
				if err != nil || strings.TrimSpace(quota) != `{"usedBytes":320,"availableBytes":780}` ||
					calls.Load() != firstQuota+1 || secondCalls.Load() != secondQuota+1 {
					t.Fatalf("explicit A quota used the wrong source or depended on live B: %q %v", quota, err)
				}
				firstBefore, secondBefore := calls.Load(), secondCalls.Load()
				list, err := invoke("dav-source-list", append(slices.Clone(cliBase), "--source-id="+explicitID))
				if err != nil || !strings.Contains(list, file) || calls.Load() != firstBefore+1 || secondCalls.Load() != secondBefore {
					t.Fatalf("named A list should not need live B: %q %v", list, err)
				}
				explicitOutput := filepath.Join(exportDir, "explicit-a")
				fetchFlags := append(slices.Clone(cliBase), "--source-id="+explicitID, "--file="+file,
					"--output="+explicitOutput, "--sha256="+fmt.Sprintf("%x", sha256.Sum256(nested)))
				note, err := invoke("dav-source-fetch", fetchFlags)
				if err != nil || !strings.HasPrefix(note, "dav-source-saved ") {
					t.Fatalf("named A file should be verified and saved: %q %v", note, err)
				}
				payload, err := os.ReadFile(explicitOutput)
				if err != nil || !bytes.Equal(payload, nested) || calls.Load() != firstBefore+2 || secondCalls.Load() != secondBefore {
					t.Fatal("wrong explicit bytes, contact, or credentials", err)
				}
				for _, extra := range [][]string{
					{"--source-id=dav-00000000000000000000000000000000"},
					{"--source-id="},
					{"--source-id=" + explicitID, "--source-id=" + expected.Active},
				} {
					note, err = invoke("dav-source-list", append(slices.Clone(cliBase), extra...))
					if err == nil || strings.Contains(note, file) || calls.Load() != firstBefore+2 || secondCalls.Load() != secondBefore {
						t.Fatal("invalid source selection fell back to a source")
					}
				}
				privateAfter, err := os.ReadFile(catalogFile)
				if err != nil || !bytes.Equal(privateBefore, privateAfter) || check().Active != expected.Active {
					t.Fatal("explicit per-operation selection changed the registered active source")
				}
				secondUnavailable.Store(false)
				again, _ := call("POST", downloadPath, selected, 200)
				if !bytes.Equal(again, secondBytes) || calls.Load() != firstBefore+2 || secondCalls.Load() != secondBefore+1 {
					t.Fatal("web Files selection did not stay on original B")
				}
				return
			}
			if authenticated {
				mode.Store(3)
				rejected, headers := call("GET", listPath, nil, http.StatusFailedDependency)
				if !bytes.Contains(rejected, []byte("dav_source_access_denied")) ||
					bytes.Contains(rejected, []byte(upstreamPassword)) || headers.Get("WWW-Authenticate") != "" {
					t.Fatal("upstream authentication details exposed")
				}
				name, _ := json.Marshal(map[string]string{"name": file})
				rejected, headers = call("POST", downloadPath, name, http.StatusFailedDependency)
				if !bytes.Contains(rejected, []byte("dav_source_access_denied")) ||
					bytes.Contains(rejected, []byte(upstreamPassword)) || headers.Get("Content-Disposition") != "" {
					t.Fatal("rejected download published or exposed authentication details")
				}
				mode.Store(0)
			}
			raw, _ = call("GET", listPath, nil, 200)
			if !bytes.Contains(raw, []byte(file)) {
				t.Fatalf("missing selected file: %q", raw)
			}
			input, _ := json.Marshal(map[string]string{"name": file})
			mode.Store(2)
			_, hdr := call("POST", downloadPath, input, 503)
			if hdr.Get("Content-Disposition") != "" {
				t.Fatal("incomplete response published an attachment")
			}
			mode.Store(1)
			call("GET", listPath, nil, 503)
			mode.Store(0)
			raw, hdr = call("POST", downloadPath, input, 200)
			mt, param, e := mime.ParseMediaType(hdr.Get("Content-Disposition"))
			if e != nil || mt != "attachment" || param["filename"] != file || !bytes.Equal(raw, known) {
				t.Fatalf("wrong managed download: %q %q %v", raw, hdr.Get("Content-Disposition"), e)
			}
			if browserRegistry || authenticated {
				folderBody := []byte(`{"folder":["年度","Q4"]}`)
				nestedBody, _ := json.Marshal(map[string]any{"folder": []string{"年度", "Q4"}, "name": file})
				before := calls.Load()
				call("POST", listPath+"/browse", []byte(`{"folder":["年度","%2e%2e"]}`), 400)
				if before != calls.Load() {
					t.Fatal("rejected nested choice reached source")
				}
				mode.Store(1)
				call("POST", listPath+"/browse", folderBody, 503)
				mode.Store(0)
				listed, _ := call("POST", listPath+"/browse", folderBody, 200)
				if !bytes.Contains(listed, []byte(file)) {
					t.Fatalf("nested list: %q", listed)
				}
				downloaded, h := call("POST", downloadPath, nestedBody, 200)
				if !bytes.Equal(downloaded, nested) || h.Get("Content-Disposition") == "" {
					t.Fatal("nested download bytes or disposition")
				}
			}
			if authenticated {
				scoped, _ := json.Marshal(map[string]any{"folder": []string{"年度", "Q4"}})
				request, err := http.NewRequestWithContext(ctx, "POST", origin+listPath+"/browse", bytes.NewReader(scoped))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", origin)
				request.Header.Set("X-Happy-Session", stamp)
				request.Header.Set("X-Happy-Owner", ownerStamp)
				request.Header.Set("X-Happy-DAV-Validators", "strong-etag")
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				var rows []struct{ Name, ETag string }
				err = json.NewDecoder(response.Body).Decode(&rows)
				response.Body.Close()
				if response.StatusCode != 200 || err != nil || len(rows) != 1 || rows[0].Name != file || rows[0].ETag != nestedVersion {
					t.Fatalf("native versioned nested list: %d %#v %v", response.StatusCode, rows, err)
				}

				call("GET", registryPath, nil, 404) // Offline registration does not enable HTTP source mutation.
				source := response.Header.Get("X-Happy-DAV-Source")
				if source == "" {
					t.Fatal("registered provider was not stamped")
				}
				call("POST", listPath+"/snapshot", scoped, 409)
				packed, zipHeaders := call("POST", listPath+"/snapshot", scoped, 200, source)
				zr, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
				if err != nil || len(zr.File) != 2 || zipHeaders.Get("Content-Type") != "application/zip" ||
					zipHeaders.Get("X-Happy-DAV-Source") != source || zipHeaders.Get("Cache-Control") != "no-store" ||
					!strings.Contains(zipHeaders.Get("Content-Disposition"), "happy-webdav.zip") {
					t.Fatalf("invalid management archive headers or ZIP: %v", err)
				}
				f, err := zr.Open("files/" + file)
				if err != nil {
					t.Fatal(err)
				}
				exact, err := io.ReadAll(f)
				f.Close()
				if err != nil || !bytes.Equal(exact, nested) {
					t.Fatal("management ZIP bytes mismatch", err)
				}
				manifest, err := zr.Open("manifest.json")
				if err != nil {
					t.Fatal(err)
				}
				check, err := io.ReadAll(manifest)
				manifest.Close()
				if err != nil || !bytes.Contains(check, []byte(fmt.Sprintf("%x", sha256.Sum256(nested)))) {
					t.Fatal("missing archive entry hash", err)
				}
				mode.Store(4)
				refused, refusedHeader := call("POST", listPath+"/snapshot", scoped, 412, source)
				mode.Store(0)
				if !bytes.Contains(refused, []byte("dav_source_revision_changed")) || refusedHeader.Get("Content-Disposition") != "" ||
					bytes.HasPrefix(refused, []byte("PK")) {
					t.Fatal("diverged provider bytes escaped as a ZIP")
				}
				treeRequest := []byte(`{"folder":["年度"],"tree":true}`)
				beforeTree := calls.Load()
				call("POST", listPath+"/snapshot", []byte(`{"folder":["年度"],"tree":null}`), 400, source)
				call("POST", listPath+"/snapshot", treeRequest, 409)
				if calls.Load() != beforeTree {
					t.Fatal("unapproved tree contacted upstream")
				}
				archive, treeHeaders := call("POST", listPath+"/snapshot", treeRequest, 200, source)
				if treeHeaders.Get("Content-Type") != "application/zip" || !strings.Contains(treeHeaders.Get("Content-Disposition"), "happy-webdav-tree.zip") {
					t.Fatal("wrong tree headers")
				}
				verifyNativeDAVTreeZIP(t, archive, "Q4/"+file, nested)
				if run == 0 && os.Getenv("HAPPY_DAV_TREE_BROWSER_WITNESS") == "1" {
					caPath := filepath.Join(t.TempDir(), "owned-browser-ca.pem")
					if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ownerCA.der}), 0600); err != nil {
						t.Fatal(err)
					}
					script := exec.CommandContext(ctx, "python3", "../../scripts/interop/webdav-tree/browser.py", origin, caPath)
					proof, err := script.CombinedOutput()
					if err != nil || !bytes.Contains(proof, []byte("CHROMIUM-TRUSTED-WEBDAV-TREE-ZIP-DOWNLOAD-PASS")) {
						t.Fatalf("owned browser reconstruction: %v %s", err, proof)
					}
					t.Log(strings.TrimSpace(string(proof)))
				}
				treeChildLists.Store(0)
				mode.Store(5)
				deniedTree, noArchive := call("POST", listPath+"/snapshot", treeRequest, 412, source)
				mode.Store(0)
				if treeChildLists.Load() != 2 || bytes.HasPrefix(deniedTree, []byte("PK")) || noArchive.Get("Content-Disposition") != "" {
					t.Fatal("changed nested listing published a ZIP")
				}
				match, _ := json.Marshal(map[string]any{"folder": []string{"年度", "Q4"}, "name": file, "ifMatch": rows[0].ETag})
				content, headers := call("POST", downloadPath, match, 200)
				if !bytes.Equal(content, nested) || headers.Get("ETag") != rows[0].ETag {
					t.Fatal("native versioned nested download did not match reviewed bytes or tag")
				}
				mode.Store(4)
				stale, headers := call("POST", downloadPath, match, 412)
				mode.Store(0)
				if !bytes.Contains(stale, []byte("dav_source_revision_changed")) || headers.Get("Content-Disposition") != "" ||
					bytes.Contains(stale, []byte("replacement should not be delivered")) {
					t.Fatal("native stale download returned attachment or wrong error")
				}
			}
			if registered {
				var receipt bytes.Buffer
				execCLI := func(command string, args []string, inline func(io.Writer) error) error {
					receipt.Reset()
					if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
						cmd := exec.CommandContext(ctx, binary, append([]string{command}, args...)...)
						cmd.Stdout, cmd.Stderr = &receipt, &receipt
						return cmd.Run()
					}
					return inline(&receipt)
				}
				base := []string{"--registered-data=" + activeDir, "--listen=" + addr}
				if authenticated {
					base = append(base, "--credential="+credential)
				}
				list := func(args []string) error {
					return execCLI(davSourceListCommand, args, func(w io.Writer) error {
						return runDAVSourceList(ctx, args, w)
					})
				}
				before := calls.Load()
				if err := list(append(append([]string{}, base...), "--collection="+dav.URL)); err == nil || calls.Load() != before {
					t.Fatal("CLI accepted mixed source selection modes")
				}
				if err := list(base); err != nil || !bytes.Contains(receipt.Bytes(), []byte(file)) {
					t.Fatalf("registered CLI listing: %q %v", receipt.String(), err)
				}
				export := filepath.Join(t.TempDir(), "export")
				if err := os.Mkdir(export, 0700); err != nil {
					t.Fatal(err)
				}
				destination := filepath.Join(export, file)
				digest := fmt.Sprintf("%x", sha256.Sum256(known))
				fetch := func(expected string) error {
					args := append(append([]string{}, base...), "--file="+file, "--output="+destination, "--sha256="+expected)
					return execCLI(davSourceFetchCommand, args, func(w io.Writer) error {
						return runDAVSourceFetch(ctx, args, w)
					})
				}
				if err := fetch(fmt.Sprintf("%064x", 1)); err == nil {
					t.Fatal("registered CLI fetch accepted wrong checksum")
				}
				if _, err := os.Stat(destination); !os.IsNotExist(err) {
					t.Fatalf("failed CLI fetch published a destination: %v", err)
				}
				if err := fetch(digest); err != nil || receipt.String() != "dav-source-saved "+digest+"\n" {
					t.Fatalf("registered CLI fetch: %q %v", receipt.String(), err)
				}
				if saved, err := os.ReadFile(destination); err != nil || !bytes.Equal(saved, known) {
					t.Fatalf("registered CLI export differs from known source bytes: %x %v", saved, err)
				}
				if authenticated {
					var catalog struct{ Active string }
					if err := execCLI(davSourceCatalogCommand, []string{"--data=" + activeDir, "--listen=" + addr}, func(w io.Writer) error {
						return runDAVSourceCatalogCLI([]string{"--data=" + activeDir, "--listen=" + addr}, w)
					}); err != nil || json.Unmarshal(receipt.Bytes(), &catalog) != nil || catalog.Active == "" {
						t.Fatalf("tree requires exact registration: %v", err)
					}
					destination := filepath.Join(export, "tree.zip")
					args := append(slices.Clone(base), "--source-id="+catalog.Active, "--folder=年度", "--output="+destination, "--tree")
					runTree := func(args []string) error {
						return execCLI(davSourceSnapshotCommand, args, func(w io.Writer) error { return runDAVSourceSnapshot(ctx, args, w) })
					}
					if err := runTree(args); err != nil {
						t.Fatalf("recursive export: %v %s", err, receipt.String())
					}
					data, err := os.ReadFile(destination)
					if err != nil {
						t.Fatal(err)
					}
					sum := fmt.Sprintf("%x", sha256.Sum256(data))
					if !bytes.Contains(receipt.Bytes(), []byte(sum)) || !bytes.Contains(receipt.Bytes(), []byte(`"directories":2`)) {
						t.Fatal("recursive private receipt mismatch")
					}
					verifyNativeDAVTreeZIP(t, data, "Q4/"+file, nested)
					bad := filepath.Join(export, "changed-tree.zip")
					args[len(args)-2] = "--output=" + bad
					treeChildLists.Store(0)
					mode.Store(5)
					if err := runTree(args); err == nil {
						t.Fatal("changed tree was published")
					}
					mode.Store(0)
					if _, err := os.Lstat(bad); !os.IsNotExist(err) || treeChildLists.Load() != 2 {
						t.Fatal("partial file published or no second listing", err)
					}
				}
				if browserRegistry || authenticated {
					innerArgs := append(append([]string{}, base...), "--folder=年度/Q4")
					if err := list(innerArgs); err != nil || !bytes.Contains(receipt.Bytes(), []byte(file)) {
						t.Fatalf("nested CLI listing: %q %v", receipt.String(), err)
					}
					innerOut := filepath.Join(export, "nested")
					innerArgs = append(innerArgs, "--file="+file, "--output="+innerOut, "--sha256="+fmt.Sprintf("%x", sha256.Sum256(nested)))
					if err := execCLI(davSourceFetchCommand, innerArgs, func(w io.Writer) error { return runDAVSourceFetch(ctx, innerArgs, w) }); err != nil {
						t.Fatalf("nested CLI fetch: %q %v", receipt.String(), err)
					}
					if bytesOnDisk, err := os.ReadFile(innerOut); err != nil || !bytes.Equal(bytesOnDisk, nested) {
						t.Fatalf("nested CLI output: %x %v", bytesOnDisk, err)
					}
				}
			}
		})
	}
}

func verifyNativeDAVTreeZIP(t *testing.T, raw []byte, rel string, want []byte) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) != 4 {
		t.Fatal("invalid recursive archive", err)
	}
	for _, name := range []string{"files/Q4/", "files/空 目录/"} {
		if !slices.ContainsFunc(z.File, func(f *zip.File) bool {
			return f.Name == name && f.FileInfo().IsDir() && f.FileInfo().Mode().Perm() == 0700
		}) {
			t.Fatal("directory absent", name)
		}
	}

	f, err := z.Open("files/" + rel)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("recursive archive wrong bytes", err)
	}
	mf, err := z.Open("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	var m struct {
		Version     int
		Directories []string
		Files       []struct {
			Name, ETag, SHA256 string
			Bytes              int
		}
	}
	if json.NewDecoder(mf).Decode(&m) != nil || m.Version != 2 || len(m.Directories) != 2 || len(m.Files) != 1 ||
		m.Files[0].Name != rel || m.Files[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(want)) || m.Files[0].Bytes != len(want) || m.Files[0].ETag != `"q4-reviewed-1"` {
		t.Fatal("wrong recursive manifest", m)
	}
}

func stageNativeFilesDAVBackup(t *testing.T, original string) string {
	t.Helper()
	work := t.TempDir()
	archive := filepath.Join(work, "cold.tar.gz")
	stageParent := filepath.Join(work, "staging")
	if err := os.Mkdir(stageParent, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(original, davSourceRegistrationFile))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "tar", "--format=gnu", "-C", original, "-czf", archive, ".").CombinedOutput(); err != nil {
		t.Fatalf("cold archive: %v %s", err, out)
	}
	if err := os.Chmod(archive, 0600); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "..", "docker", "stage-cold-restore.py")
	out, err := exec.CommandContext(t.Context(), "python3", script, archive, "--sha256", fmt.Sprintf("%x", sha256.Sum256(payload)), "--private-parent", stageParent).CombinedOutput()
	const receipt = "restore_stage_ready "
	if err != nil || !bytes.HasPrefix(out, []byte(receipt)) {
		t.Fatalf("cold restore: %v %s", err, out)
	}
	staged := strings.TrimSpace(strings.TrimPrefix(string(out), receipt))
	if filepath.Dir(staged) != stageParent {
		t.Fatal("restore did not create a new staged data directory")
	}
	manifest := filepath.Join(staged, davSourceRegistrationFile)
	restored, err := os.ReadFile(manifest)
	if err != nil || !bytes.Equal(restored, before) {
		t.Fatalf("restored WebDAV registration differs: %v", err)
	}
	info, err := os.Stat(manifest)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("restored manifest is not private: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staged, "dav-ca.pem")); !os.IsNotExist(err) {
		t.Fatal("original CA input was unexpectedly included")
	}
	return staged
}

// Independent test source: sends the RFC 4331 properties in two propstats.
func davProcessQuotaFixture(w http.ResponseWriter, r *http.Request, used, available uint64) {
	w.WriteHeader(http.StatusMultiStatus)
	fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:quota-used-bytes>%d</d:quota-used-bytes></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat><d:propstat><d:prop><d:quota-available-bytes>%d</d:quota-available-bytes></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, r.URL.EscapedPath(), used, available)
}
