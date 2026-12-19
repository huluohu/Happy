package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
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

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestBaiduNativeInstallProfileRestartAndDisable(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	data, private, journal := filepath.Join(root, "data"), filepath.Join(root, "private"), filepath.Join(root, "journal")
	for _, p := range []string{data, private, journal} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned Baidu fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(data, "state.json")
	owner, e := core.OpenLocalIdentity(state, policy)
	if e != nil {
		t.Fatal(e)
	}
	pass := "owned Happy Baidu deployment password"
	setup, e := owner.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Baidu native operator"}, pass)
	if e != nil {
		owner.Close()
		t.Fatal(e)
	}
	if _, e = owner.Execute(setup.ID, true); e != nil {
		owner.Close()
		t.Fatal(e)
	}
	owner.Close()
	owner, e = core.OpenLocalIdentity(state, nil)
	if e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(private, "owner-enrollment-input.json")
	loginInput, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
	if e = os.WriteFile(input, loginInput, 0600); e != nil {
		owner.Close()
		t.Fatal(e)
	}
	if e = owner.EnrollOwnedFolders(t.Context(), input, func(core.LocalFolderEnrollmentPlan) bool { return true }); e != nil {
		owner.Close()
		t.Fatal(e)
	}
	if e = os.Remove(input); e != nil {
		owner.Close()
		t.Fatal(e)
	}
	owner.Close()
	reserve := func() string {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		a := l.Addr().String()
		l.Close()
		return a
	}
	bind := reserve()
	_, port, _ := net.SplitHostPort(bind)
	origin, callback := "https://localhost:"+port, "http://"+reserve()+"/baidu/oauth"
	secret, profile, writeProfile := filepath.Join(private, "baidu.secret"), filepath.Join(private, "baidu.json"), filepath.Join(private, "baidu-write.json")
	const fake = "owned-baidu-fixture-secret"
	write := func(p string, b []byte) {
		t.Helper()
		if e = os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(secret, []byte(fake))
	v := map[string]any{"version": 1, "clientId": "ownedFixtureBaidu", "clientSecretFile": secret, "folder": "/approved", "callback": callback}
	raw, _ := json.Marshal(v)
	write(profile, raw)
	initArgs := []string{baiduJournalCommand, "--init-new", journal}
	var initJournal *exec.Cmd
	if exe := os.Getenv("HAPPY_TEST_BAIDU_PROFILE_EXECUTABLE"); exe != "" {
		initJournal = exec.CommandContext(t.Context(), exe, initArgs...)
	} else {
		initJournal = exec.CommandContext(t.Context(), os.Args[0],
			append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, initArgs...)...)
		initJournal.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	}
	initialized, e := initJournal.Output()
	if e != nil {
		t.Fatal(e)
	}
	var enrollment cloudstorage.BaiduJournalEnrollment
	if e = json.Unmarshal(initialized, &enrollment); e != nil || enrollment.Directory != journal {
		t.Fatal("fresh journal receipt does not name the private fixture root", e)
	}
	journalIdentity, fingerprint := enrollment.Identity, enrollment.Fingerprint
	v["uploadJournalDirectory"] = enrollment.Directory
	v["uploadJournalIdentity"] = journalIdentity
	v["uploadJournalFingerprint"] = fingerprint

	raw, _ = json.Marshal(v)
	write(writeProfile, raw)
	tlsInput, _, roots := nativeManagementTLSFixture(t, private)
	args := []string{"--listen=" + bind, "--data=" + data, "--management-origin=" + origin, "--management-tls-input=" + tlsInput}
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "HAPPY_BAIDU_NETDISK_") {
			env = append(env, v)
		}
	}
	newCommand := func(ctx context.Context, path string, legacy, previous bool) *exec.Cmd {
		wire := append([]string(nil), args...)
		if path != "" {
			wire = append(wire, "--baidu-profile="+path)
		}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, wire...)...)
		cmd.Env = append(append([]string(nil), env...), "HAPPY_TEST_RCLONE_CLI=1")
		exe := os.Getenv("HAPPY_TEST_BAIDU_PROFILE_EXECUTABLE")
		if previous && os.Getenv("HAPPY_TEST_BAIDU_PREVIOUS_EXECUTABLE") != "" {
			exe = os.Getenv("HAPPY_TEST_BAIDU_PREVIOUS_EXECUTABLE")
		}
		if exe != "" {
			cmd = exec.CommandContext(ctx, exe, wire...)
			cmd.Env = append([]string(nil), env...)
		}
		if legacy {
			cmd.Env = append(cmd.Env, "HAPPY_BAIDU_NETDISK_FOLDER=/ambiguous")
		}
		return cmd
	}
	const retained = "independent original Happy file contents"
	var originalReadReview string
	var coldReviewedChecked bool
	run := func(path string, prep, previous, seed bool) {
		t.Helper()
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		cmd := newCommand(ctx, path, false, previous)
		buf := new(bytes.Buffer)
		cmd.Stdout = buf
		cmd.Stderr = buf
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() {
			_ = cmd.Process.Signal(os.Interrupt)
			if e := cmd.Wait(); e != nil {
				t.Error("Baidu process graceful shutdown", e, buf.String())
			}
			if strings.Contains(buf.String(), fake) {
				t.Error("credential printed")
			}
		}()
		jar, _ := cookiejar.New(nil)
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Jar: jar, Timeout: time.Second}
		ready := false
		for until := time.Now().Add(8 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			r, e := client.Get(origin + "/api/auth/mode")
			if e == nil {
				r.Body.Close()
				if r.StatusCode == 200 {
					ready = true
					break
				}
			}
		}
		if !ready {
			t.Fatal("native Baidu management unavailable")
		}
		stamp := ""
		call := func(method, path, body string, want int) string {
			r, _ := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
			if method == "POST" {
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", origin)
			}
			if stamp != "" {
				r.Header.Set("X-Happy-Session", stamp)
			}
			res, e := client.Do(r)
			if e != nil {
				t.Fatal(path, e)
			}
			defer res.Body.Close()
			b, e := io.ReadAll(io.LimitReader(res.Body, 200<<10))
			if e != nil || res.StatusCode != want || bytes.Contains(b, []byte(fake)) {
				t.Fatalf("%s: got %d want %d", path, res.StatusCode, want)
			}
			return string(b)
		}
		login, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
		call("POST", "/api/login", string(login), 200)
		var me struct{ Session struct{ Stamp string } }
		if json.Unmarshal([]byte(call("GET", "/api/account/me", "", 200)), &me) != nil || len(me.Session.Stamp) != 64 {
			t.Fatal("original local owner not admitted")
		}
		stamp = me.Session.Stamp
		type localListing struct {
			Version, Generation uint64
			Current             struct{ Revision uint64 }
			Items               []struct {
				ID, Name, SHA256 string
				Revision         json.RawMessage
			}
		}
		list := func() localListing {
			var v localListing
			if json.Unmarshal([]byte(call("GET", "/api/files/folders?parent=root", "", 200)), &v) != nil || v.Current.Revision == 0 {
				t.Fatal("local original folder missing")
			}
			return v
		}
		if seed {
			v := list()
			raw, _ := json.Marshal(map[string]any{"parent": "root", "name": "keep.txt", "parentRevision": v.Current.Revision, "version": v.Version, "generation": v.Generation})
			r, _ := http.NewRequestWithContext(ctx, "POST", origin+"/api/files/folders/upload", strings.NewReader(retained))
			r.Header.Set("Origin", origin)
			r.Header.Set("X-Happy-Session", stamp)
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("X-Happy-Folder-Upload", base64.RawURLEncoding.EncodeToString(raw))
			res, e := client.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			if res.StatusCode != 201 {
				t.Fatal("seeding exact local file", res.StatusCode)
			}
		}
		v := list()
		if len(v.Items) != 1 || v.Items[0].Name != "keep.txt" {
			t.Fatal("local file did not survive", v.Items)
		}
		item := v.Items[0]
		request, _ := json.Marshal(map[string]any{"parent": "root", "fileId": item.ID, "revision": item.Revision, "sha256": item.SHA256})
		if body := call("POST", "/api/files/folders/download", string(request), 200); body != retained {
			t.Fatal("retained file bytes changed")
		}
		base := "/api/cloud-storage/baidu/"
		reviewedInput, err := json.Marshal(map[string]string{
			"appId": "ownedFixtureBaidu", "folder": "/approved", "callback": callback,
		})
		if err != nil {
			t.Fatal(err)
		}
		readPendingReview := func() cloudstorage.BrowserStatus {
			t.Helper()
			var pending cloudstorage.BrowserStatus
			if err := json.Unmarshal([]byte(call("GET", base+"status", "", 200)), &pending); err != nil ||
				!pending.Awaiting || len(pending.BaiduReviewID) != 43 {
				t.Fatal("native selected profile did not expose the owner's pending directory review")
			}
			return pending
		}
		beginReviewed := func() (cloudstorage.BrowserStart, string) {
			t.Helper()
			var start cloudstorage.BrowserStart
			if err := json.Unmarshal([]byte(call("POST", base+"directory/begin-reviewed", string(reviewedInput), 200)), &start); err != nil ||
				start.Folder != "/approved" || start.URL == "" {
				t.Fatal("native selected profile did not return the requested consent link")
			}
			// The product deliberately excludes the review ID from BrowserStart's
			// JSON. Read it through the original authenticated status endpoint.
			pending := readPendingReview()
			if pending.Ready || pending.BaiduPendingURL != start.URL {
				t.Fatal("the selected directory review is not the consent just prepared")
			}
			return start, pending.BaiduReviewID
		}
		setup := func(mode, custody, consent string, directory bool) {
			t.Helper()
			// The explicitly selected previous binary predates this endpoint.
			if previous && os.Getenv("HAPPY_TEST_BAIDU_PREVIOUS_EXECUTABLE") != "" {
				return
			}
			raw := call("GET", base+"setup/status", "", 200)
			var got cloudstorage.BaiduSetup
			var fields map[string]json.RawMessage
			want := cloudstorage.BaiduSetup{Mode: mode, WriteCustody: custody, Consent: consent, Directory: directory}
			if json.Unmarshal([]byte(raw), &got) != nil || got != want ||
				json.Unmarshal([]byte(raw), &fields) != nil || len(fields) != 5 || fields["settingsEditable"] == nil {
				t.Fatal("live setup response crossed its fixed read-only contract")
			}
		}
		status := call("GET", base+"status", "", 200)
		if path == "" {
			setup("not-configured", "not-applicable", "not-applicable", false)
			if !previous || os.Getenv("HAPPY_TEST_BAIDU_PREVIOUS_EXECUTABLE") == "" {
				call("POST", base+"setup/status", `{"clientSecret":"owned-fixture-refused-bootstrap"}`, 405)
				setup("not-configured", "not-applicable", "not-applicable", false)
				call("POST", base+"begin", "{}", 404)
				call("POST", base+"directory/begin-reviewed", string(reviewedInput), 404)
			}
			if strings.Contains(status, `"available":true`) {
				t.Fatal("Baidu profile not disabled")
			}
			call("GET", base+"schedule/status", "", 404)
			return
		}
		var capability cloudstorage.BrowserStatus
		if json.Unmarshal([]byte(status), &capability) != nil || !capability.Available || !capability.Directory ||
			capability.Connected || capability.Authorized || capability.Ready || capability.Awaiting || capability.BaiduPendingURL != "" ||
			capability.BaiduReviewID != "" || capability.BaiduGrantID != "" {
			t.Fatal("native directory did not advertise unconnected startup without old consent", status)
		}
		writer := path == writeProfile
		if !writer && !prep && originalReadReview != "" && strings.Contains(status, originalReadReview) {
			t.Fatal("new read-only process returned the old callback review")
		}
		mode, custody := "managed-read-only", "not-applicable"
		if writer {
			mode, custody = "managed-sync", "ready"
		}
		setup(mode, custody, "required", true)
		if capability.BaiduUpload || capability.BaiduScheduleUpload != writer {
			t.Fatal("native read and write profile capabilities were not kept separate", status)
		}
		if writer {
			if report := call("GET", base+"upload-schedule/status", "", 200); !strings.Contains(report, `"state":"idle"`) {
				t.Fatal("resumed an outbound task", report)
			}
			active := list()
			payload, err := json.Marshal(map[string]any{"confirm": true, "remoteFolder": "/approved", "localSource": map[string]any{
				"parent": "root", "parentRevision": active.Current.Revision, "version": active.Version, "generation": active.Generation,
			}})
			if err != nil {
				t.Fatal(err)
			}
			call("POST", base+"upload-schedule/start", string(payload), 409)
		}
		if report := call("GET", base+"schedule/status", "", 200); !strings.Contains(report, `"state":"idle"`) {
			t.Fatal("resumed an old task", report)
		}
		call("POST", base+"schedule/start", `{"confirm":true,"sourceFolder":"/approved","destination":{"parent":"root","parentRevision":1,"version":1,"generation":1}}`, 409)
		if prep {
			var start cloudstorage.BrowserStart
			var reviewBeforeCallback string
			if writer {
				if json.Unmarshal([]byte(call("POST", base+"begin", "{}", 200)), &start) != nil {
					t.Fatal("no consent intent")
				}
			} else {
				start, reviewBeforeCallback = beginReviewed()
			}
			u, e := url.Parse(start.URL)
			if e != nil || u.Host != "pan.baidu.com" || u.Path != "/union/oauth/authorize" || u.Query().Get("redirect_uri") != callback ||
				u.Query().Get("authorization_type") != "directory" {
				t.Fatal("wrong native OAuth contract")
			}
			call("POST", base+"directory/finish", "{}", 409)
			setup(mode, custody, "pending", true)
			if !writer {
				// A pending startup grant has no connected revision to approve.
				// Keep it pending for the process restart instead of revoking
				// another view's lease through the original unreviewed wire.
				raw := call("POST", base+"disconnect", "{}", 409)
				var refusal map[string]string
				if json.Unmarshal([]byte(raw), &refusal) != nil || len(refusal) != 1 ||
					refusal["code"] != "baidu_disconnect_review_required" {
					t.Fatal("pending grant did not refuse unreviewed disconnect")
				}
				setup(mode, custody, "pending", true)
			}
			{
				// Receive an owned same-host callback without allowing any
				// exchange. The next native process must not recover it.
				localCallback, err := url.Parse(callback)
				if err != nil || localCallback.Hostname() != "127.0.0.1" {
					t.Fatal("fixture callback is not IPv4 loopback")
				}
				q := localCallback.Query()
				q.Set("state", u.Query().Get("state"))
				q.Set("code", "owned-fixture-unexchanged-code")
				localCallback.RawQuery = q.Encode()
				local := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
				defer local.CloseIdleConnections()
				wrong := *localCallback
				wrongState := wrong.Query()
				wrongState.Set("state", "unrelated-owner-state")
				wrong.RawQuery = wrongState.Encode()
				invalid, err := local.Get(wrong.String())
				if err != nil {
					t.Fatal("synthetic mismatched callback:", err)
				}
				invalid.Body.Close()
				if invalid.StatusCode != 400 {
					t.Fatal("loopback alone was treated as callback authority", invalid.StatusCode)
				}
				setup(mode, custody, "pending", true)
				res, err := local.Get(localCallback.String())
				if err != nil {
					t.Fatal("local Baidu callback:", err)
				}
				body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
				res.Body.Close()
				if err != nil || res.StatusCode != 200 || !bytes.Contains(body, []byte("Authorization was received")) {
					t.Fatal("local pending callback was not received", res.StatusCode, err)
				}
				var pending cloudstorage.BrowserStatus
				raw := call("GET", base+"status", "", 200)
				if json.Unmarshal([]byte(raw), &pending) != nil || !pending.Ready || pending.Connected || pending.Authorized ||
					len(pending.BaiduReviewID) != 43 || pending.BaiduPendingURL != "" || strings.Contains(raw, "owned-fixture-unexchanged-code") {
					t.Fatal("received synthetic callback was not private and unexchanged")
				}
				setup(mode, custody, "review-required", true)
				if !writer {
					if pending.BaiduReviewID != reviewBeforeCallback {
						t.Fatal("native callback did not retain the original review")
					}
					originalReadReview = pending.BaiduReviewID
					for _, route := range []string{"upload-schedule/status", "pair-schedule/status"} {
						call("GET", base+route, "", 404)
					}
					again := call("GET", base+"status", "", 200)
					if again != raw {
						t.Fatal("read-only status advanced or replaced the original unexchanged review")
					}
					if got := list(); len(got.Items) != 1 || got.Items[0].ID != item.ID || got.Items[0].SHA256 != item.SHA256 {
						t.Fatal("read-only callback or status changed the original local file")
					}
				}
				// Deliberately leave it pending. No finish call with a code.
			}
		} else {
			call("POST", base+"directory/finish", "{}", 409)
			if !writer && originalReadReview != "" && !coldReviewedChecked {
				_, newReview := beginReviewed()
				if newReview == originalReadReview {
					t.Fatal("new native process reused the old review")
				}
				setup(mode, custody, "pending", true)
				cancelReview := func(review string, want int) {
					t.Helper()
					in, err := json.Marshal(map[string]string{"review": review})
					if err != nil {
						t.Fatal(err)
					}
					call("POST", base+"directory/cancel", string(in), want)
				}
				// Cancellation is local-only even if a regression retained the
				// historical code, so this test cannot exchange it.
				cancelReview(originalReadReview, 409)
				setup(mode, custody, "pending", true)
				if readPendingReview().BaiduReviewID != newReview {
					t.Fatal("discarding the historical review changed the new owner review")
				}
				cancelReview(newReview, 200)
				setup(mode, custody, "required", true)
				coldReviewedChecked = true
			}
		}
	}
	run("", false, true, true)
	run(profile, true, false, false)
	run(writeProfile, true, false, false)
	run(writeProfile, false, false, false)
	t.Log("native writer profile survived restart on the original private directories; no pending consent or scheduled upload recovered")
	run("", false, true, false)
	run(profile, false, false, false)
	if !coldReviewedChecked {
		t.Fatal("cold native reviewed entry was not exercised")
	}

	// The source instance is now stopped. Restore only its ordinary data to
	// a new destination, never the private profile or write-fence directory.
	originalData := data
	restored := filepath.Join(root, "independent-restore")
	if err := filepath.WalkDir(originalData, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(originalData, path)
		if err != nil {
			return err
		}
		target := filepath.Join(restored, rel)
		if entry.IsDir() {
			return os.Mkdir(target, 0700)
		}
		if !entry.Type().IsRegular() {
			t.Fatalf("unexpected non-regular data in cold copy: %s", rel)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(fake)) || bytes.Contains(b, []byte(journal)) ||
			bytes.Contains(b, []byte(private)) || entry.Name() == "baidu.secret" ||
			entry.Name() == "baidu.json" || entry.Name() == "baidu-write.json" {
			t.Fatalf("cold copy would include private Baidu material in %s", rel)
		}
		return os.WriteFile(target, b, 0600)
	}); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HAPPY_TEST_BAIDU_STAGED_RESTORE") == "1" {
		restored = filepath.Dir(stageOwnedNativeColdState(t, state))
		t.Log("used supported checksum-verified archive staging for the independent cold volume")
	}
	data = restored
	args[1] = "--data=" + data
	run("", false, false, false)
	run(profile, false, false, false)
	run(writeProfile, false, false, false)
	if err := os.Rename(journal, journal+".retained"); err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		b, err := newCommand(ctx, writeProfile, false, false).CombinedOutput()
		if err == nil || !strings.Contains(string(b), "baidu") || bytes.Contains(b, []byte(fake)) {
			t.Fatal("native cold restore with missing or replaced write journal was not refused")
		}
	}
	refused()
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	refused()
	// A byte-identical marker copied with an empty/stale journal cannot make a
	// substitute original even at exactly the same pathname and file mode.
	write(filepath.Join(journal, "baidu-journal.identity"), []byte(journalIdentity+"\n"))
	refused()
	run(profile, false, false, false) // Read-only recovery remains independent.
	if err := os.RemoveAll(journal); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(journal+".retained", journal); err != nil {
		t.Fatal(err)
	}
	run(writeProfile, false, false, false) // Only the actual original may enable writing.
	t.Log("independent cold copy retained the original login and file; a cloned marker cannot restore write authority")

	data = originalData
	args[1] = "--data=" + data

	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	out, e := newCommand(ctx, profile, true, false).CombinedOutput()
	if e == nil || !strings.Contains(string(out), "cannot be combined") || bytes.Contains(out, []byte(fake)) {
		t.Fatal("mixed legacy/new profile did not fail safely")
	}
	b, e := os.ReadFile(state)
	if e != nil || bytes.Contains(b, []byte(fake)) || bytes.Contains(b, []byte("owned-fixture-unexchanged-code")) ||
		bytes.Contains(b, []byte("owned-fixture-refused-bootstrap")) {
		t.Fatal("provider credential or pending code written in normal data directory")
	}
	entries, e := os.ReadDir(journal)
	if e != nil || len(entries) != 1 || entries[0].Name() != "baidu-journal.identity" {
		t.Fatal("unapproved upload changed the original journal", e)
	}
}
