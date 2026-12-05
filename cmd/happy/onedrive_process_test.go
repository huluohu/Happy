package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOneDriveActualNativeStartupAndRestartIdle(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	private := filepath.Join(root, "private")
	for _, p := range []string{dir, private} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	p, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned drive fixture","license":"CC0","entries":["blocked synthetic fixture password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), p)
	if e != nil {
		t.Fatal(e)
	}
	pass := "owned Happy OneDrive process fixture password"
	setup, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned OneDrive"}, pass)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(setup.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	profile := filepath.Join(private, "onedrive.json")
	if e = os.WriteFile(profile, []byte(`{"version":1,"clientId":"fixture-app","clientSecret":"native-fixture-secret","driveId":"drive","folderId":"folder","downloadOrigin":"https://one.files.1drv.com"}`), 0600); e != nil {
		t.Fatal(e)
	}
	createProfile := ""
	if os.Getenv("HAPPY_NATIVE_ONEDRIVE_CREATE_READY") == "1" {
		journal := filepath.Join(root, "upload-journal")
		if e := os.Mkdir(journal, 0700); e != nil {
			t.Fatal(e)
		}
		createProfile = filepath.Join(private, "create-only.json")
		raw, e := json.Marshal(map[string]any{"version": 1, "writeClientId": "fixture-upload-app", "writeClientSecret": "native-write-fixture-secret", "uploadOrigin": "https://one.up.1drv.com", "journalDirectory": journal})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(createProfile, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := l.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	l.Close()
	origin := "https://localhost:" + port
	tlsInput, _, roots := nativeManagementTLSFixture(t, private)
	regionEnv := []string{}
	directoryMode := os.Getenv("HAPPY_TEST_NATIVE_BAIDU_DIRECTORY") == "1"
	var loopback string
	if directoryMode {
		callback, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		loopback = "http://" + callback.Addr().String() + "/baidu/callback"
		callback.Close()
	}
	if os.Getenv("HAPPY_NATIVE_REGIONAL_READY") == "1" {
		for _, p := range []struct{ prefix, id, folder string }{
			{"HAPPY_GOOGLE_DRIVE_", "independent-test.apps.googleusercontent.com", "fixtureFolder"},
			{"HAPPY_BAIDU_NETDISK_", "independentBaiduTest", "/approved"},
			{"HAPPY_DROPBOX_", "independentDropboxTest", "/approved"},
		} {
			key := filepath.Join(private, p.prefix+"key")
			if e := os.WriteFile(key, []byte("owned-native-fixture-secret"), 0600); e != nil {
				t.Fatal(e)
			}
			regionEnv = append(regionEnv, p.prefix+"CLIENT_ID="+p.id, p.prefix+"FOLDER="+p.folder, p.prefix+"CLIENT_SECRET_FILE="+key)
			if p.prefix == "HAPPY_BAIDU_NETDISK_" && directoryMode {
				regionEnv = append(regionEnv, p.prefix+"DIRECTORY_CALLBACK="+loopback)
			}

		}
		if os.Getenv("HAPPY_NATIVE_DROPBOX_FILL") == "1" {
			journal := filepath.Join(private, "dropbox-journal")
			if e := os.Mkdir(journal, 0700); e != nil {
				t.Fatal(e)
			}
			regionEnv = append(regionEnv, "HAPPY_DROPBOX_JOURNAL_DIR="+journal)
		}
		if os.Getenv("HAPPY_NATIVE_GOOGLE_UPLOAD") == "1" {
			journal := filepath.Join(private, "google-journal")
			if e := os.Mkdir(journal, 0700); e != nil {
				t.Fatal(e)
			}
			regionEnv = append(regionEnv, "HAPPY_GOOGLE_DRIVE_UPLOAD_JOURNAL_DIR="+journal)
		}
		if os.Getenv("HAPPY_NATIVE_REGIONAL_PICKER") == "1" {
			regionEnv = append(regionEnv, "HAPPY_GOOGLE_DRIVE_PICKER_PROJECT_NUMBER=1234567890", "HAPPY_GOOGLE_DRIVE_PICKER_BROWSER_KEY=synthetic-browser-key")
		}
	}
	run := func(prepare bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		defer cancel()
		args := []string{"--listen=" + bind, "--data=" + dir, "--management-origin=" + origin, "--management-tls-input=" + tlsInput, "--onedrive-profile=" + profile}
		if createProfile != "" {
			args = append(args, "--onedrive-create-profile="+createProfile)
		}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		if bin := os.Getenv("HAPPY_NATIVE_ONEDRIVE_BINARY"); bin != "" {
			cmd = exec.CommandContext(ctx, bin, args...)
		}
		if len(cmd.Env) == 0 {
			cmd.Env = os.Environ()
		}
		cmd.Env = append(cmd.Env, regionEnv...)
		buf := new(bytes.Buffer)
		cmd.Stdout = buf
		cmd.Stderr = buf
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() {
			_ = cmd.Process.Signal(os.Interrupt)
			if e := cmd.Wait(); e != nil {
				t.Errorf("native exit failed: %v %s", e, buf.String())
			}
		}()
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "localhost"}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
		defer transport.CloseIdleConnections()
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Transport: transport, Jar: jar, Timeout: 2 * time.Second}
		ready := false
		for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			rsp, e := client.Get(origin + "/api/auth/mode")
			if e == nil {
				rsp.Body.Close()
				if rsp.StatusCode == 200 {
					ready = true
					break
				}
			}
		}
		if !ready {
			t.Fatal("native TLS preparation unavailable")
		}
		var stamp string
		call := func(method, path, data string, expected int) string {
			req, _ := http.NewRequest(method, origin+path, strings.NewReader(data))
			if method == "POST" {
				req.Header.Set("Origin", origin)
				req.Header.Set("Content-Type", "application/json")
			}
			if stamp != "" {
				req.Header.Set("X-Happy-Session", stamp)
			}
			resp, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if e != nil || resp.StatusCode != expected {
				t.Fatalf("%s: %d want %d (%s)", path, resp.StatusCode, expected, b)
			}
			return string(b)
		}
		login, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
		call("POST", "/api/login", string(login), 200)
		var me struct{ Session struct{ Stamp string } }
		if json.Unmarshal([]byte(call("GET", "/api/account/me", "", 200)), &me) != nil || len(me.Session.Stamp) != 64 {
			t.Fatal("stamp missing")
		}
		stamp = me.Session.Stamp
		if len(regionEnv) > 0 {
			for _, name := range []string{"google", "baidu", "dropbox"} {
				base := "/api/cloud-storage/" + name + "/"
				status := call("GET", base+"status", "", 200)
				if !strings.Contains(status, `"available":true`) || !strings.Contains(status, `"connected":false`) || strings.Contains(status, "fixture-secret") {
					t.Fatal("unverified cloud configuration")
				}
				if name == "dropbox" && os.Getenv("HAPPY_NATIVE_DROPBOX_FILL") == "1" {
					if !strings.Contains(status, `"writeAvailable":true`) || strings.Contains(status, `"writeAuthorized":true`) {
						t.Fatal("unsafe initial Dropbox write state")
					}
					call("POST", base+"write/begin", "{}", 409)
					call("POST", base+"fill/commit", `{"reviewId":"invalid","confirm":true}`, 409)
				}
				if name == "google" && os.Getenv("HAPPY_NATIVE_REGIONAL_PICKER") == "1" {
					if !strings.Contains(status, `"picker":true`) {
						t.Fatal("native Picker not active")
					}
					call("POST", base+"picker-ticket", `{"mode":"folder"}`, 409)
				}
				if name == "google" && os.Getenv("HAPPY_NATIVE_GOOGLE_UPLOAD") == "1" {
					if strings.Contains(status, `"googleUpload":true`) {
						t.Fatal("upload visible without approved grant")
					}
					call("POST", base+"upload/preview", `{"name":"readme.txt","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","size":4}`, 404)
					call("POST", base+"upload/check", `{"name":"readme.txt"}`, 404)
				}
				call("GET", base+"list", "", 409)
				if name == "baidu" {
					if directoryMode {
						if !strings.Contains(status, `"directory":true`) {
							t.Fatal("directory startup mode unavailable", status)
						}
						scheduled := call("GET", base+"schedule/status", "", 200)
						if !strings.Contains(scheduled, `"state":"idle"`) || strings.Contains(scheduled, `"active":true`) {
							t.Fatal("native scheduled import unexpectedly active", scheduled)
						}
						call("POST", base+"schedule/start", `{"confirm":true,"sourceFolder":"/approved","destination":{"parent":"root","parentRevision":1,"version":1,"generation":1}}`, 409)
						call("POST", base+"schedule/stop", "{}", 200)
					} else {
						call("GET", base+"schedule/status", "", 404)
					}
				}
				if prepare && name == "baidu" && directoryMode {
					var start struct{ URL string }
					if json.Unmarshal([]byte(call("POST", base+"begin", "{}", 200)), &start) != nil {
						t.Fatal("missing directory consent")
					}
					link, e := url.Parse(start.URL)
					if e != nil || link.Scheme != "https" || link.Host != "pan.baidu.com" || link.Path != "/union/oauth/authorize" ||
						link.Query().Get("redirect_uri") != loopback || link.Query().Get("authorization_type") != "directory" {
						t.Fatal("unexpected official directory consent")
					}
					call("POST", base+"directory/finish", "{}", 409)
					call("POST", base+"disconnect", "{}", 200)
					call("POST", base+"directory/finish", "{}", 409)
					continue
				}
				if prepare {
					var start struct{ URL string }
					if json.Unmarshal([]byte(call("POST", base+"begin", "{}", 200)), &start) != nil || strings.Contains(start.URL, "fixture-secret") {
						t.Fatal("consent leak")
					}
					link, e := url.Parse(start.URL)
					host := "accounts.google.com"
					if name == "baidu" {
						host = "openapi.baidu.com"
					}
					if name == "dropbox" {
						host = "www.dropbox.com"
					}
					if e != nil || link.Host != host || link.Query().Get("redirect_uri") != origin+base+"oauth/callback" {
						t.Fatal("wrong callback")
					}
					call("POST", base+"disconnect", "{}", 200)
					in, _ := json.Marshal(map[string]string{"state": link.Query().Get("state"), "code": "never-send"})
					call("POST", base+"complete", string(in), 409)
				}
			}
			if !strings.Contains(call("GET", "/cloud-storage", "", 200), "网盘") {
				t.Fatal("native cloud page missing")
			}
		}
		st := call("GET", "/api/onedrive/status", "", 200)
		if !strings.Contains(st, `"available":true`) || !strings.Contains(st, `"connected":false`) {
			t.Fatal(st)
		}
		if createProfile != "" {
			added := call("GET", "/api/onedrive/upload/status", "", 200)
			if !strings.Contains(added, `"available":true`) || !strings.Contains(added, `"phase":"idle"`) || strings.Contains(added, "native-write-fixture-secret") {
				t.Fatal("unsafe initial write configuration", added)
			}
			call("POST", "/api/onedrive/upload/connect", `{}`, 409)
			call("POST", "/api/onedrive/upload/commit", `{"confirm":true,"reviewId":"no-approval"}`, 409)
		}
		if prepare {
			var v struct{ AuthorizationURL string }
			if json.Unmarshal([]byte(call("POST", "/api/onedrive/connect", "{}", 200)), &v) != nil {
				t.Fatal("consent link missing")
			}
			consent, e := url.Parse(v.AuthorizationURL)
			if e != nil || consent.Host != "login.microsoftonline.com" || consent.Query().Get("scope") != "Files.Read" || consent.Query().Get("redirect_uri") != origin+"/api/onedrive/oauth/callback" || strings.Contains(v.AuthorizationURL, "native-fixture-secret") {
				t.Fatal("consent exceeded its boundary")
			}
			call("POST", "/api/onedrive/disconnect", "{}", 200)
			call("GET", "/api/onedrive/oauth/callback?code=stale-owned-code&state="+url.QueryEscape(consent.Query().Get("state")), "", 200)
		}
		call("POST", "/api/onedrive/list", `{}`, 409)
		call("POST", "/api/onedrive/download", `{"itemId":"file"}`, 409)
		call("POST", "/api/onedrive/export", `{"entries":[]}`, 409)
	}
	run(true)
	run(false)
}
