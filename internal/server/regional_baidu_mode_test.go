//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type ownedBaiduModeTransport func(*http.Request) (*http.Response, error)

func (f ownedBaiduModeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBaiduRelayedModeOwnerHTTPS(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("relay needs non-root")
	}
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	relay, err := os.MkdirTemp("", "bd-mode.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(relay)
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(relay, "fixture.sock"), Net: "unix"})
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("test environment denies AF_UNIX sockets: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	socket.Close()
	journal := filepath.Join(t.TempDir(), "journal")
	identity := strings.Repeat("a", 64)
	if os.Mkdir(journal, 0700) != nil || os.WriteFile(filepath.Join(journal, "baidu-journal.identity"), []byte(identity+"\n"), 0600) != nil {
		t.Fatal("journal fixture")
	}
	fingerprint, err := cloudstorage.BaiduUploadJournalFingerprint(journal)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	callback := "http://" + addr + "/baidu/oauth"
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cloudstorage.RunBaiduCallbackRelay(ctx, relay, callback) }()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("owned relay did not stop")
		}
	}()
	for deadline := time.Now().Add(3 * time.Second); ; {
		conn, e := net.DialTimeout("tcp4", addr, time.Millisecond*100)
		if e == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(time.Millisecond * 10)
	}
	var calls atomic.Int32
	tr := ownedBaiduModeTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Host != "pan.baidu.com" || r.URL.Path != "/xpan/oauth/get" || r.URL.Query().Get("method") != "token" {
			t.Errorf("unapproved provider operation: %s", r.URL.Path)
			return nil, fmt.Errorf("unexpected operation")
		}
		body := fmt.Sprintf(`{"errno":0,"data":{"access_token":"fixture-only","scope":"basic,netdisk","authorized_paths":["/approved"],"expires_in":3600,"redirect_uri":%q}}`, callback+"?state="+url.QueryEscape(r.URL.Query().Get("state")))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	current := true
	configure := func(folder string) error {
		return s.ConfigureRegionalBaiduRelayedSync("ownedBaidu", "synthetic-secret", folder, callback, relay, journal, identity, fingerprint, func() bool { return current }, tr)
	}
	if e := configure("/approved"); e != nil {
		t.Fatal(e)
	}
	const prefix = "/api/cloud-storage/baidu/"
	check := func(action string, request any, want int, out any) {
		t.Helper()
		r := owner.call(t, prefix+action, request)
		if r.status != want || (out != nil && json.Unmarshal(r.body, out) != nil) {
			t.Fatalf("%s: got %d %s", action, r.status, r.body)
		}
	}
	status := func() cloudstorage.BrowserStatus {
		var st cloudstorage.BrowserStatus
		check("status", nil, 200, &st)
		return st
	}
	connect := func() string {
		t.Helper()
		var begun cloudstorage.BrowserStart
		check("begin", map[string]string{}, 200, &begun)
		u, e := url.Parse(begun.URL)
		if e != nil {
			t.Fatal(e)
		}
		client := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
		res, e := client.Get(callback + "?code=owned-once&state=" + url.QueryEscape(u.Query().Get("state")))
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		st := status()
		if !st.Ready || st.BaiduReviewID == "" {
			t.Fatal("no reviewed callback", res.StatusCode)
		}
		check("directory/finish", map[string]string{"review": st.BaiduReviewID}, 200, nil)
		st = status()
		if !st.Connected || st.BaiduDisconnectRevision == "" {
			t.Fatal("not connected")
		}
		return st.BaiduDisconnectRevision
	}
	var setup cloudstorage.BaiduSetup
	check("setup/status", nil, 200, &setup)
	if !setup.SettingsEditable || setup.Mode != "managed-sync" || calls.Load() != 0 {
		t.Fatal(setup)
	}
	grant := connect()
	req := map[string]string{"revision": grant, "expected": "timed", "mode": "manual"}
	if r := anon.call(t, prefix+"setup/mode", req); r.status != 401 {
		t.Fatalf("anonymous mode: %d", r.status)
	}
	check("setup/mode", map[string]string{"revision": grant, "expected": "manual", "mode": "timed"}, 409, nil)
	current = false
	check("setup/mode", req, 409, nil)
	current = true
	if status().BaiduDisconnectRevision != grant || calls.Load() != 1 {
		t.Fatal("refusal retired grant or contacted provider")
	}
	var ack map[string]string
	check("setup/mode", req, 200, &ack)
	if ack["state"] != "mode_saved" || ack["mode"] != "manual" || status().Connected || status().BaiduScheduleUpload {
		t.Fatal("mode not applied or old grant retained", ack)
	}
	check("setup/mode", req, 409, nil)
	if calls.Load() != 1 {
		t.Fatal("mode mutation contacted provider")
	}
	if e := configure("/approved"); e != nil {
		t.Fatal(e)
	}
	check("setup/status", nil, 200, &setup)
	if setup.Mode != "managed-manual-upload" || status().Connected {
		t.Fatal("mode or fresh runtime consent lost", setup)
	}
	if e := configure("/replaced"); e == nil {
		t.Fatal("unapproved alignment inherited persisted preference")
	}
	next := connect()
	check("setup/mode", map[string]string{"revision": next, "expected": "manual", "mode": "timed"}, 200, nil)
	if st := status(); st.Connected || !st.BaiduScheduleUpload || calls.Load() != 2 {
		t.Fatal("did not retire manually granted session or contacted provider")
	}
}

type baiduModeHTTPFixture struct {
	regionalRouteFixture
	active               bool
	lease, binding, mode string
}

func (f *baiduModeHTTPFixture) ChangeBaiduRelayedMode(_ string, grant, expected, next string, persist func(string, func()) bool) (retired, applied bool) {
	if !f.active || grant != f.lease || expected != f.mode {
		return false, false
	}
	pass := persist(f.binding, func() { f.active = false })
	if pass {
		f.mode = next
	}
	return !f.active, pass
}

// Test actual local HTTPS auth, storage and confirmation; the independent
// cloudstorage test exercises the concrete provider lease implementation.
func TestBaiduRelayedModePersistenceThroughManagementHTTPS(t *testing.T) {
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	binding, lease := strings.Repeat("a", 64), strings.Repeat("b", 64)
	fixture := &baiduModeHTTPFixture{active: true, lease: lease, binding: binding, mode: "timed"}
	s.regionalStorage = map[string]regionalStorageProvider{"baidu": fixture}
	const route = "/api/cloud-storage/baidu/setup/mode"
	req := map[string]string{"revision": lease, "expected": "timed", "mode": "manual"}
	if r := anon.call(t, route, req); r.status != 401 || !fixture.active {
		t.Fatal("unapproved mode", r.status)
	}
	if r := owner.call(t, route, map[string]string{"revision": lease, "expected": "timed", "mode": "forced"}); r.status != 409 || !fixture.active {
		t.Fatal("invalid persistence accepted", r.status)
	}
	if r := owner.call(t, route, req); r.status != 200 || fixture.active || !strings.Contains(string(r.body), "mode_saved") {
		t.Fatal("not applied and retired", r.status, string(r.body))
	}
	if got, err := s.gateway.ReadBaiduRelayedMode(binding); err != nil || got != "manual" {
		t.Fatal("not persisted", got, err)
	}
	if _, err := s.gateway.ReadBaiduRelayedMode(strings.Repeat("c", 64)); err == nil {
		t.Fatal("different profile inherited preference")
	}
	if r := owner.call(t, route, req); r.status != 409 {
		t.Fatal("retired grant reused", r.status)
	}
}

var _ regionalBaiduModeWriter = (*baiduModeHTTPFixture)(nil)
var _ regionalBaiduModeWriter = (*cloudstorage.BrowserConnection)(nil)
