package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestAlipanNativeProfilesActualProcess(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	data, private := filepath.Join(root, "data"), filepath.Join(root, "private")
	for _, dir := range []string{data, private} {
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	previous := os.Getenv("HAPPY_TEST_ALIPAN_PREVIOUS_EXECUTABLE")
	current := os.Getenv("HAPPY_TEST_ALIPAN_NATIVE_EXECUTABLE")
	executable := current
	const policyWire = `{"version":1,"source":"owned QR fixture","license":"CC0","entries":["blocked synthetic password"]}`
	pass := "synthetic native Alipan operator password"
	if previous != "" {
		if !filepath.IsAbs(previous) || !filepath.IsAbs(current) || previous == current {
			t.Fatal("independent previous/current executable paths are required")
		}
		policyPath := filepath.Join(private, "password-policy.json")
		if e = os.WriteFile(policyPath, []byte(policyWire), 0600); e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 22*time.Second)
		out, err := exec.CommandContext(ctx, "python3", "../../scripts/interop/alipan/enroll-owned-native.py", previous, data, policyPath).CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("fresh install enrollment through previous Linux PTY: %v %s", err, out)
		}
	} else {
		policy, err := identity.ParsePasswordPolicy([]byte(policyWire))
		if err != nil {
			t.Fatal(err)
		}
		owner, err := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
		if err != nil {
			t.Fatal(err)
		}
		p, err := owner.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Ali native operator"}, pass)
		if err == nil {
			_, err = owner.Execute(p.ID, true)
		}
		owner.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	tlsInput, caPath, roots := nativeManagementTLSFixture(t, private, true)
	b, e := os.ReadFile(tlsInput)
	if e != nil {
		t.Fatal(e)
	}
	raw := map[string]string{}
	if e = json.Unmarshal(b, &raw); e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair([]byte(raw["certificatePEM"]), []byte(raw["privateKeyPEM"]))
	if e != nil {
		t.Fatal(e)
	}
	sha := sha256.Sum256(cert.Certificate[1])
	caWire, _ := os.ReadFile(caPath)
	if block, _ := pem.Decode(caWire); block == nil || !bytes.Equal(block.Bytes, cert.Certificate[1]) {
		t.Fatal("owned CA mismatch")
	}
	start := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	const token = "owned-native-test-access-ONLY"
	const original = "approved fixture object for native Alipan"
	type stored struct {
		name, id, parts, value string
		confirmed              bool
	}
	var box sync.Mutex
	files := map[string]*stored{}
	var writer atomic.Bool
	var creates, puts, completes, roster atomic.Int32
	writes := func() [3]int32 { return [3]int32{creates.Load(), puts.Load(), completes.Load()} }
	upload := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pieces := strings.Split(r.URL.Path, "/")
		if len(pieces) != 5 || pieces[1] != "parts" || r.Method != "PUT" || r.URL.RawQuery != "fixture_sig=owned" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || pieces[3] != "owned-part" || pieces[4] != "1" {
			t.Error("invalid isolated part")
			w.WriteHeader(403)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 4096))
		box.Lock()
		defer box.Unlock()
		f := files[pieces[2]]
		if e != nil || f == nil || f.parts != "" {
			t.Error("unadmitted part replay")
			w.WriteHeader(403)
			return
		}
		f.parts = string(raw)
		puts.Add(1)
		w.Header().Set("ETag", `"isolated-part"`)
	}))
	var apiCalls, mediaCalls, decoyCalls atomic.Int32
	var locatorMode atomic.Int32
	decoy := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyCalls.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unapproved source received authorization")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	control := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, Timeout: 2 * time.Second}
	if r, err := control.Get(decoy.URL + "/reachable"); err != nil || r.StatusCode != http.StatusNoContent {
		t.Fatal("independent owned decoy not reachable", err)
	} else {
		r.Body.Close()
		control.CloseIdleConnections()
	}
	if decoyCalls.Load() != 1 {
		t.Fatal("owned decoy reachability was not proved")
	}
	var holdRead atomic.Bool
	var shortGrant atomic.Int32
	readEntered, readCancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	completeEntered, completeCancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	allowLateComplete, completeReleased := make(chan struct{}), make(chan struct{}, 1)
	media := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mediaCalls.Add(1)
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/bytes/") || r.URL.RawQuery != "signature=owned" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unwanted request to byte host")
			w.WriteHeader(403)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/bytes/")
		if id == "First" {
			if locatorMode.Load() == 3 {
				http.Redirect(w, r, decoy.URL+"/redirected", http.StatusTemporaryRedirect)
				return
			}
			if holdRead.Load() {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				readEntered <- struct{}{}
				select {
				case <-r.Context().Done():
					readCancelled <- struct{}{}
				case <-time.After(3 * time.Second):
					t.Error("expired grant did not cancel the in-flight content source")
					io.WriteString(w, original)
				}
				return
			}
			io.WriteString(w, original)
			return
		}
		box.Lock()
		defer box.Unlock()
		if f := files[id]; f != nil && f.value != "" {
			io.WriteString(w, f.value)
			return
		}
		t.Error("unadmitted media file")
		w.WriteHeader(404)
	}))
	var mutex sync.Mutex
	var challenge string
	var wrongAccount atomic.Bool
	api := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		deny := func() { t.Error("unexpected fixture contract request", r.URL.Path); w.WriteHeader(403) }
		id := "owned-person"
		if wrongAccount.Load() {
			id = "another-person"
		}
		switch r.URL.Path {
		case "/oauth/authorize/qrcode":
			var req struct {
				Client    string   `json:"client_id"`
				Scopes    []string `json:"scopes"`
				Challenge string   `json:"code_challenge"`
				Method    string   `json:"code_challenge_method"`
			}
			scopes := []string{"user:base", "file:all:read"}
			if writer.Load() {
				scopes = append(scopes, "file:all:write")
			}
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Client != "owned-native" || !slices.Equal(req.Scopes, scopes) || req.Method != "S256" || len(req.Challenge) != 43 || r.Header.Get("Authorization") != "" {
				deny()
				return
			}
			mutex.Lock()
			challenge = req.Challenge
			mutex.Unlock()
			enc.Encode(map[string]string{"sid": "ownedNativeSID", "qrCodeUrl": "https://" + r.Host + "/qr"})
		case "/oauth/qrcode/ownedNativeSID/status":
			if r.Method != "GET" || r.Header.Get("Authorization") != "" {
				deny()
				return
			}
			enc.Encode(map[string]string{"status": "LoginSuccess", "authCode": "ownedNativeOnce"})
		case "/oauth/access_token":
			req := map[string]string{}
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&req) != nil || req["code"] != "ownedNativeOnce" || req["grant_type"] != "authorization_code" || req["client_id"] != "owned-native" {
				deny()
				return
			}
			key := sha256.Sum256([]byte(req["code_verifier"]))
			mutex.Lock()
			match := challenge == base64.RawURLEncoding.EncodeToString(key[:]) && challenge != ""
			challenge = ""
			mutex.Unlock()
			if !match {
				deny()
				return
			}
			seconds := 180
			if ttl := shortGrant.Load(); ttl != 0 {
				seconds = int(ttl)
			}
			enc.Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": seconds})
		default:
			if r.Header.Get("Authorization") != "Bearer "+token {
				deny()
				return
			}
			row := func(id string) map[string]any {
				name, payload := id+".txt", original
				if f := files[id]; f != nil {
					name, payload = f.name, f.value
				}
				return map[string]any{"file_id": id, "drive_id": "owned-drive", "parent_file_id": "owned-folder", "name": name, "type": "file", "size": len(payload)}
			}
			box.Lock()
			locked := true
			defer func() {
				if locked {
					box.Unlock()
				}
			}()
			switch r.URL.Path {
			case "/oauth/users/scopes":
				grants := []map[string]string{{"scope": "user:base"}, {"scope": "file:all:read"}}
				if writer.Load() {
					grants = append(grants, map[string]string{"scope": "file:all:write"})
				}
				enc.Encode(map[string]any{"id": id, "scopes": grants})
			case "/adrive/v1.0/user/getDriveInfo":
				enc.Encode(map[string]string{"user_id": id, "default_drive_id": "owned-drive"})
			case "/adrive/v1.0/openFile/list":
				in := map[string]any{}
				if json.NewDecoder(r.Body).Decode(&in) != nil || in["drive_id"] != "owned-drive" || in["parent_file_id"] != "owned-folder" {
					deny()
					return
				}
				if in["marker"] == nil {
					enc.Encode(map[string]any{"items": []any{row("First")}, "next_marker": "next"})
				} else if in["marker"] == "next" {
					items := []any{row("Second")}
					if f := files["Verified"]; f != nil && f.value != "" {
						items = append(items, row("Verified"))
					}
					enc.Encode(map[string]any{"items": items})
				} else {
					deny()
				}
			case "/adrive/v1.0/openFile/get":
				in := map[string]string{}
				if json.NewDecoder(r.Body).Decode(&in) != nil || in["drive_id"] != "owned-drive" || (in["file_id"] != "First" && (files[in["file_id"]] == nil || files[in["file_id"]].value == "")) {
					deny()
					return
				}
				enc.Encode(row(in["file_id"]))
			case "/adrive/v1.0/openFile/getDownloadUrl":
				in := map[string]any{}
				if json.NewDecoder(r.Body).Decode(&in) != nil {
					deny()
					return
				}
				file, _ := in["file_id"].(string)
				if file != "First" && (files[file] == nil || files[file].value == "") {
					deny()
					return
				}
				source := media.URL
				switch locatorMode.Load() {
				case 1:
					source = decoy.URL
				case 2:
					source = "https://openapi.alipan.invalid:443"
				case 4:
					source = upload.URL // Different approved role, still not a download host.
				}
				enc.Encode(map[string]string{"url": source + "/bytes/" + file + "?signature=owned", "method": "GET", "expiration": time.Now().Add(time.Minute).Format(time.RFC3339)})
			case "/adrive/v1.0/openFile/create":
				in := map[string]any{}
				if !writer.Load() || json.NewDecoder(r.Body).Decode(&in) != nil || in["drive_id"] != "owned-drive" || in["parent_file_id"] != "owned-folder" || in["check_name_mode"] != "refuse" || in["type"] != "file" {
					deny()
					return
				}
				name, _ := in["name"].(string)
				file := ""
				switch name {
				case "known.bin":
					file = "Verified"
				case "lost.bin":
					file = "Uncertain"
				case "cross-window.bin":
					file = "CrossWindow"
				case "roster-drift.bin":
					file = "RosterDrift"
				}
				if file == "" || files[file] != nil {
					deny()
					return
				}
				files[file] = &stored{name: name, id: file}
				creates.Add(1)
				enc.Encode(map[string]any{"drive_id": "owned-drive", "file_id": file, "parent_file_id": "owned-folder", "file_name": name, "upload_id": "owned-part", "part_info_list": []map[string]any{{"part_number": 1, "upload_url": upload.URL + "/parts/" + file + "/owned-part/1?fixture_sig=owned"}}})
			case "/adrive/v1.0/openFile/listUploadedParts":
				var in map[string]string
				if !writer.Load() || json.NewDecoder(r.Body).Decode(&in) != nil || in["drive_id"] != "owned-drive" ||
					in["upload_id"] != "owned-part" || in["part_number_marker"] != "" {
					deny()
					return
				}
				f := files[in["file_id"]]
				if f == nil || f.parts == "" || f.value != "" {
					deny()
					return
				}
				roster.Add(1)
				tag := `"isolated-part"`
				if f.id == "RosterDrift" {
					tag = `"different-part"`
				} else {
					f.confirmed = true
				}
				enc.Encode(map[string]any{"drive_id": "owned-drive", "upload_id": "owned-part",
					"uploaded_parts": []any{map[string]any{"part_number": 1, "part_size": len(f.parts), "etag": tag}}})
			case "/adrive/v1.0/openFile/complete":
				in := map[string]string{}
				if !writer.Load() || json.NewDecoder(r.Body).Decode(&in) != nil || in["drive_id"] != "owned-drive" || in["upload_id"] != "owned-part" {
					deny()
					return
				}
				f := files[in["file_id"]]
				if f == nil || !f.confirmed || f.parts == "" || f.value != "" {
					deny()
					return
				}
				f.value = f.parts
				completes.Add(1)
				if f.id == "Uncertain" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if f.id == "CrossWindow" {
					// Independent provider committed once. Hold the reply,
					// without blocking the next authorized account window.
					id := f.id
					box.Unlock()
					locked = false
					completeEntered <- struct{}{}
					select {
					case <-r.Context().Done():
						completeCancelled <- struct{}{}
					case <-time.After(5 * time.Second):
						t.Error("old completion outlived its grant")
						return
					}
					select {
					case <-allowLateComplete:
						_ = enc.Encode(map[string]string{"drive_id": "owned-drive", "file_id": id})
						completeReleased <- struct{}{}
					case <-time.After(6 * time.Second):
						t.Error("fresh-window check did not release old response")
					}
					return
				}
				enc.Encode(map[string]string{"drive_id": "owned-drive", "file_id": f.id})
			default:
				deny()
			}
		}
	}))
	profile := filepath.Join(private, "alipan.json")
	spec := map[string]any{"version": 1, "mode": "owned-reference", "clientId": "owned-native", "accountId": "owned-person", "driveId": "owned-drive", "folderId": "owned-folder", "apiOrigin": api.URL, "qrOrigin": api.URL, "mediaOrigin": media.URL, "caFile": caPath, "caSha256": hex.EncodeToString(sha[:])}
	writeProfile := func(file string, changes map[string]any) {
		t.Helper()
		fields := map[string]any{}
		for k, v := range spec {
			fields[k] = v
		}
		for k, v := range changes {
			fields[k] = v
		}
		b, _ := json.Marshal(fields)
		if e = os.WriteFile(file, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	writeProfile(profile, nil)
	writerProfile := filepath.Join(private, "alipan-write.json")
	journal := filepath.Join(root, "journal")
	if e = os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	marker := strings.Repeat("a1", 32)
	if e = os.WriteFile(filepath.Join(journal, "alipan-journal.identity"), []byte(marker+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	fp, e := cloudstorage.AlipanOwnedJournalFingerprint(journal)
	if e != nil {
		t.Fatal(e)
	}
	var journalOutput bytes.Buffer
	if e := runAlipanJournal([]string{"--fingerprint", journal}, &journalOutput); e != nil || strings.TrimSpace(journalOutput.String()) != fp {
		t.Fatal("offline writer enrollment did not identify the original journal")
	}

	writerFields := map[string]any{"mode": "owned-write-reference", "uploadOrigin": upload.URL, "journalDirectory": journal, "journalIdentity": marker, "journalFingerprint": fp}
	writeProfile(writerProfile, writerFields)
	copied := filepath.Join(root, "copied")
	if e = os.Mkdir(copied, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(copied, "alipan-journal.identity"), []byte(marker+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	invalidWriter := filepath.Join(private, "copied.json")
	copySpec := map[string]any{}
	for k, v := range writerFields {
		copySpec[k] = v
	}
	copySpec["journalDirectory"] = copied
	writeProfile(invalidWriter, copySpec)
	if c, e := core.LoadAlipanOwnedWriteProfile(invalidWriter, data, "https://localhost:32179"); e == nil || c != nil {
		t.Fatal("copied journal gained writer authority")
	}

	if c, e := core.LoadAlipanOwnedReadProfile(writerProfile, data, "https://localhost:32179"); e == nil || c != nil {
		t.Fatal("read opt-in enabled writer")
	}
	if c, e := core.LoadAlipanOwnedWriteProfile(profile, data, "https://localhost:32179"); e == nil || c != nil {
		t.Fatal("reader file accepted as writer")
	}

	for name, changes := range map[string]map[string]any{"external": {"apiOrigin": "https://openapi.alipan.com:443"}, "wrong-ca": {"caSha256": strings.Repeat("0", 64)}, "mode": {"mode": "vendor"}, "write": {"write": true}, "inline-token": {"accessToken": "not-a-config-field"}, "same-site": {"mediaOrigin": api.URL}} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(private, name+".json")
			writeProfile(file, changes)
			if c, e := core.LoadAlipanOwnedReadProfile(file, data, "https://localhost:32179"); e == nil || c != nil {
				t.Fatal("unsafe profile admitted")
			}
		})
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://localhost:" + port
	const prefix = "/api/cloud-storage/alipan-reference/"
	command := func(ctx context.Context, path string) *exec.Cmd {
		args := []string{"--listen=" + bind, "--data=" + data, "--management-origin=" + origin, "--management-tls-input=" + tlsInput}
		if path != "" {
			flag := "--alipan-read-profile="
			if path == writerProfile || path == invalidWriter {
				flag = "--alipan-write-profile="
			}
			args = append(args, flag+path)
		}
		if b := executable; b != "" {
			return exec.CommandContext(ctx, b, args...)
		}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		return cmd
	}
	run := func(path string, step int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
		defer cancel()
		writer.Store(path == writerProfile)
		cmd := command(ctx, path)
		var logs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &logs, &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = cmd.Process.Signal(os.Interrupt)
			if err := cmd.Wait(); err != nil || strings.Contains(logs.String(), token) {
				t.Error("native process failed or exposed grant", err)
			}
		}()
		jar, _ := cookiejar.New(nil)
		trans := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		defer trans.CloseIdleConnections()
		httpc := &http.Client{Transport: trans, Jar: jar, Timeout: 2 * time.Second}
		for until := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			r, err := httpc.Get(origin + "/api/auth/mode")
			if err == nil {
				r.Body.Close()
				if r.StatusCode == 200 {
					break
				}
			}
			if time.Now().After(until) {
				t.Fatal("local native readiness not reached")
			}
		}
		stamp := ""
		call := func(method, target, in string, want int) string {
			t.Helper()
			r, _ := http.NewRequestWithContext(ctx, method, origin+target, strings.NewReader(in))
			if stamp != "" {
				r.Header.Set("X-Happy-Session", stamp)
			}
			if method == "POST" {
				r.Header.Set("Origin", origin)
				r.Header.Set("Content-Type", "application/json")
			}
			resp, err := httpc.Do(r)
			if err != nil {
				t.Fatal(target, err)
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != want || bytes.Contains(b, []byte(token)) {
				t.Fatal(target, resp.StatusCode, want, string(b))
			}
			return string(b)
		}
		wire, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
		call("POST", "/api/login", string(wire), 200)
		var me struct{ Session struct{ Stamp string } }
		if json.Unmarshal([]byte(call("GET", "/api/account/me", "", 200)), &me) != nil || len(me.Session.Stamp) != 64 {
			t.Fatal("owner missing")
		}
		stamp = me.Session.Stamp
		readStatus := func() (v struct{ Available, Connected, AlipanWrite bool }) {
			if json.Unmarshal([]byte(call("GET", prefix+"status", "", 200)), &v) != nil {
				t.Fatal("status malformed")
			}
			return
		}
		before := apiCalls.Load()
		st := readStatus()
		if st.Connected || st.AlipanWrite != (path == writerProfile) || st.Available != (path != "") {
			t.Fatal("unexpected default/read-only state", st)
		}
		if step != 1 && step != 4 && step != 5 && step != 6 && step != 7 && step != 8 && step != 9 && step != 10 {
			want := 404
			if path != "" {
				want = 409
			}
			call("GET", prefix+"list", "", want)
			if apiCalls.Load() != before {
				t.Fatal("default or restarted profile caused traffic")
			}
			return
		}
		begin := func() string {
			var v struct{ Handle string }
			if json.Unmarshal([]byte(call("POST", prefix+"begin", "{}", 200)), &v) != nil || len(v.Handle) != 43 {
				t.Fatal("missing QR handle")
			}
			out, _ := json.Marshal(map[string]string{"handle": v.Handle})
			return string(out)
		}
		wrongAccount.Store(true)
		call("POST", prefix+"qr/poll", begin(), 409)
		wrongAccount.Store(false)
		switch step {
		case 7:
			shortGrant.Store(1)
		case 8:
			shortGrant.Store(2)
		}
		call("POST", prefix+"qr/poll", begin(), 200)
		shortGrant.Store(0)
		if step == 7 {
			holdRead.Store(true)
			defer holdRead.Store(false)
			// No status, poll, disconnect or timer test override is issued
			// while the real HTTPS body is waiting. Only its bound grant
			// can cancel it before the management request client times out.
			httpc.Timeout = 5 * time.Second
			r, _ := http.NewRequestWithContext(ctx, "POST", origin+prefix+"download", strings.NewReader(`{"id":"First"}`))
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Happy-Session", stamp)
			resp, err := httpc.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode == 200 || bytes.Contains(body, []byte(original)) {
				t.Fatal("expired content was returned to the operator", resp.StatusCode, err)
			}
			select {
			case <-readEntered:
			default:
				t.Fatal("expired body probe did not reach the authorized content server")
			}
			select {
			case <-readCancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("grant expiry did not cancel the original content request")
			}
			before := apiCalls.Load()
			call("GET", prefix+"list", "", 409)
			if apiCalls.Load() != before || readStatus().Connected {
				t.Fatal("expired lease was still authorized")
			}
			t.Log("Native browser API cancelled a held HTTPS download body at grant expiry without a separate poll or delivering content.")
			return
		}
		if step == 4 || step == 5 || step == 8 || step == 9 || step == 10 {
			knownPayload, lostPayload := "exact newly written native bytes", "exact committed bytes but missing provider reply"
			uploadOne := func(name, payload, want string) {
				t.Helper()
				sha := sha256.Sum256([]byte(payload))
				raw, _ := json.Marshal(map[string]any{"name": name, "sha256": hex.EncodeToString(sha[:]), "size": len(payload)})
				prior := writes()
				review := struct{ Review string }{}
				if json.Unmarshal([]byte(call("POST", prefix+"write/preview", string(raw), 200)), &review) != nil || len(review.Review) != 43 || writes() != prior {
					t.Fatal("preview did not stay local")
				}
				r, _ := http.NewRequestWithContext(ctx, "POST", origin+prefix+"write/commit", strings.NewReader(payload))
				r.Header.Set("Origin", origin)
				r.Header.Set("X-Happy-Session", stamp)
				r.Header.Set("Content-Type", "application/octet-stream")
				r.Header.Set("X-Happy-Upload-Review", review.Review)
				res, e := httpc.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				out := struct{ State string }{}
				e = json.NewDecoder(res.Body).Decode(&out)
				res.Body.Close()
				if want == "rejected-at-expiry" {
					if res.StatusCode != 409 || out.State == "verified" {
						t.Fatal("the old window claimed that an unanswered upload succeeded", res.StatusCode, out.State, e)
					}
					return
				}
				if e != nil || res.StatusCode != 200 || out.State != want {
					t.Fatal("unexpected upload result", name, res.StatusCode, out.State, want, e)
				}
			}
			if step >= 9 {
				const payload = "bytes staged but the server reports a different part receipt"
				uploadOne("roster-drift.bin", payload, "unknown")
				box.Lock()
				f := files["RosterDrift"]
				held := f != nil && f.parts == payload && !f.confirmed && f.value == ""
				box.Unlock()
				if !held || writes() != [3]int32{4, 4, 3} || roster.Load() != 4 {
					t.Fatal("staged mismatch was committed or was replayed across process restart", held, writes(), roster.Load())
				}
				return
			}
			if step == 8 {
				httpc.Timeout = 5 * time.Second
				const payload = "held final response from the previous authorized window"
				uploadOne("cross-window.bin", payload, "rejected-at-expiry")
				for _, event := range []<-chan struct{}{completeEntered, completeCancelled} {
					select {
					case <-event:
					case <-time.After(time.Second):
						t.Fatal("completed upload did not cross the authorization expiry boundary")
					}
				}
				if got := writes(); got != [3]int32{3, 3, 3} || readStatus().Connected {
					t.Fatal("old grant remained connected or made unexpected writes", got)
				}
				defer func() {
					select {
					case <-allowLateComplete:
					default:
						close(allowLateComplete)
					}
				}()
				call("POST", prefix+"qr/poll", begin(), 200)
				if !readStatus().Connected {
					t.Fatal("new explicit authorization unusable")
				}
				close(allowLateComplete)
				select {
				case <-completeReleased:
				case <-time.After(2 * time.Second):
					t.Fatal("old simulated service did not release the late result")
				}
				if !readStatus().Connected {
					t.Fatal("late previous-window reply changed fresh authorization")
				}
				uploadOne("cross-window.bin", payload, "unknown")
				out := call("POST", prefix+"write/check", `{"name":"cross-window.bin"}`, 200)
				box.Lock()
				persisted := files["CrossWindow"].value
				box.Unlock()
				if !strings.Contains(out, `"state":"verified"`) || writes() != [3]int32{3, 3, 3} || persisted != payload {
					t.Fatal("fresh window replayed a write or failed exact old result verification", out, writes())
				}
				t.Log("Native late completion crossed expiry: old grant cancelled, fresh QR stayed connected, original completed object reconciled read-only with identical bytes and zero replays.")
				return
			}
			if step == 4 {
				uploadOne("known.bin", knownPayload, "verified")
				uploadOne("known.bin", "must not overwrite", "kept")
				uploadOne("lost.bin", lostPayload, "unknown")
				if writes() != [3]int32{2, 2, 2} {
					t.Fatal("file overwrite or wrong write counts", writes())
				}
			} else {
				uploadOne("lost.bin", lostPayload, "unknown")
				out := call("POST", prefix+"write/check", `{"name":"lost.bin"}`, 200)
				if !strings.Contains(out, `"state":"verified"`) || writes() != [3]int32{2, 2, 2} {
					t.Fatal("uncertain upload was replayed or no verified receipt", out, writes())
				}
				box.Lock()
				if files["Verified"].value != knownPayload || files["Uncertain"].value != lostPayload {
					t.Fatal("wrong committed bytes")
				}
				box.Unlock()
			}
			call("POST", prefix+"disconnect", "{}", 200)
			before = apiCalls.Load()
			call("GET", prefix+"list", "", 409)
			if apiCalls.Load() != before {
				t.Fatal("disconnected writer still contacted service")
			}
			return
		}

		list := call("GET", prefix+"list", "", 200)
		if !strings.Contains(list, "First.txt") || !strings.Contains(list, "Second.txt") {
			t.Fatal("incomplete paged roster")
		}
		beforeMedia := mediaCalls.Load()
		if got := call("POST", prefix+"download", `{"id":"First"}`, 200); got != original || mediaCalls.Load() != beforeMedia+1 {
			t.Fatal("wrong body", got)
		}
		if step == 6 || step == 1 {
			beforeWrite := writes()
			startMedia := mediaCalls.Load()
			for _, mode := range []int32{1, 2, 4, 3} {
				locatorMode.Store(mode)
				call("POST", prefix+"download", `{"id":"First"}`, 409)
			}
			locatorMode.Store(0)
			if mediaCalls.Load() != startMedia+1 || decoyCalls.Load() != 1 || writes() != beforeWrite {
				t.Fatal("unapproved, differently privileged, or redirected download contacted its destination")
			}
		}
		before = apiCalls.Load()
		call("POST", prefix+"write/preview", "{}", 404)
		call("POST", prefix+"pair-schedule/start", "{}", 404)
		call("POST", prefix+"disconnect", "{}", 200)
		call("GET", prefix+"list", "", 409)
		if apiCalls.Load() != before {
			t.Fatal("disconnected/read-only action hit API")
		}
	}
	// These process-level profiles cannot be used as a production or
	// externally resolved entry point, even if a local decoy is reachable.
	for _, which := range []string{"external", "missing", "mode"} {
		ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
		out, err := command(ctx, filepath.Join(private, which+".json")).CombinedOutput()
		expired := ctx.Err()
		stop()
		if err == nil || expired != nil || !bytes.Contains(out, []byte("alipan profile could not be enabled")) ||
			apiCalls.Load() != 0 || mediaCalls.Load() != 0 || decoyCalls.Load() != 1 {
			t.Fatal("unapproved native profile was not rejected before provider work", which, err)
		}
	}
	clash := command(t.Context(), writerProfile)
	clash.Args = append(clash.Args, "--alipan-read-profile="+profile)
	if out, e := clash.CombinedOutput(); e == nil || !bytes.Contains(out, []byte("alipan read and write profiles are exclusive")) || apiCalls.Load() != 0 {
		t.Fatal("mutually exclusive profiles not enforced")
	}

	if previous != "" {
		executable = previous
		run("", 0)
		run(profile, 1)
		executable = current
		t.Log("Previous native binary enrolled a fresh owner via the real PTY; owner authenticated and read from the synthetic drive over verified HTTPS before the executable was upgraded.")
	}
	run("", 0)
	run(profile, 1)
	run(profile, 2)
	run("", 3)
	run(writerProfile, 4)

	if previous != "" {
		original := data
		archive := filepath.Join(root, "happy-data-owned.tar.gz")
		if out, err := exec.Command("tar", "--format=gnu", "-czf", archive, "-C", original, ".").CombinedOutput(); err != nil {
			t.Fatalf("archive stopped native product: %v %s", err, out)
		}
		if err := os.Chmod(archive, 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(archive)
		if err != nil {
			t.Fatal(err)
		}
		parent := filepath.Join(root, "recovery")
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		stage := func(hash string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "python3", "../../docker/stage-cold-restore.py", archive, "--sha256", hash, "--private-parent", parent).CombinedOutput()
		}
		if out, err := stage(strings.Repeat("0", 64)); err == nil || !bytes.Contains(out, []byte("restore_stage_refused")) {
			t.Fatal("independent restore accepted an unverified digest")
		}
		if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
			t.Fatal("failed staging left a recovery directory")
		}
		out, err := stage(fmt.Sprintf("%x", sha256.Sum256(raw)))
		line := strings.TrimSpace(string(out))
		if err != nil || !strings.HasPrefix(line, "restore_stage_ready ") {
			t.Fatalf("stage verified cold archive: %v %s", err, out)
		}
		data = strings.TrimPrefix(line, "restore_stage_ready ")
		if filepath.Dir(data) != parent || data == original {
			t.Fatal("recovery did not use an independent directory")
		}
		if err := os.Rename(original, filepath.Join(root, "offline-original")); err != nil {
			t.Fatal(err)
		}
		if err := filepath.WalkDir(data, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			wire, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, privateValue := range []string{token, marker, fp, "BEGIN PRIVATE KEY", "owned-write-reference"} {
				if bytes.Contains(wire, []byte(privateValue)) {
					return fmt.Errorf("private authority entered the data backup: %s", entry.Name())
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		run("", 0)
		run(profile, 6)
		if writes() != [3]int32{2, 2, 2} {
			t.Fatal("independent default/read-only recovery replayed a write")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		before := apiCalls.Load()
		out, err = command(ctx, invalidWriter).CombinedOutput()
		expired := ctx.Err()
		cancel()
		if err == nil || expired != nil || bytes.Contains(out, []byte(token)) || apiCalls.Load() != before || writes() != [3]int32{2, 2, 2} {
			t.Fatal("a copied writer journal did not fail before provider I/O")
		}
	}
	run(writerProfile, 5)
	run(profile, 7)
	run(profile, 1)
	run(profile, 2)
	run(writerProfile, 8)
	run(writerProfile, 9)
	run(writerProfile, 10)
	t.Log("Native write profile withheld a mismatched part receipt from finalization and sent no second create, part, roster, or completion after a new process and explicit authorization.")
	if previous != "" {
		t.Log("Upgraded native process restored into an independent data directory with the original offline. Original owner retained, stale archive and copied writer journal denied, default/reader non-writing, original journal reconciled without replay.")
	}
	t.Log("Actual native startup: default off, private read-only profile, scoped QR, complete pagination, exact bytes and no token to byte host; disconnect/restart and profile removal cause no calls. Independently enabled writer verified an exact new upload, did not replace the same name, and checked a committed-but-unanswered upload after process restart without creating, resending, or completing it again.")
}
