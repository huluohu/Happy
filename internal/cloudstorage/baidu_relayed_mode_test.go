//go:build linux

package cloudstorage

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBaiduRelayedModeRetiresOnlyOriginalLease(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("relay requires non-root")
	}
	relay, e := os.MkdirTemp("", "bd-mode.")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(relay)
	journal := filepath.Join(t.TempDir(), "journal")
	identity := strings.Repeat("a", 64)
	if os.Mkdir(journal, 0700) != nil || os.WriteFile(filepath.Join(journal, "baidu-journal.identity"), []byte(identity+"\n"), 0600) != nil {
		t.Fatal("journal fixture")
	}
	fingerprint, e := BaiduUploadJournalFingerprint(journal)
	if e != nil {
		t.Fatal(e)
	}
	peer := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("mode test contacted provider: %s", r.URL.Path)
		return nil, ErrProvider
	})
	build := func(timed bool) *BrowserConnection {
		cfg := NewBaiduRelayedManualUploadBrowser
		if timed {
			cfg = NewBaiduRelayedSyncBrowser
		}
		c, e := cfg("ownedBaidu", "fixture-secret", "http://127.0.0.1:18790/baidu/oauth", "/approved", relay, journal, identity, fingerprint, func() bool { return true }, peer)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	binding := strings.Repeat("b", 64)
	if build(false).ConfigureBaiduRelayedMode("timed", binding, func() bool { return true }) {
		t.Fatal("manual-only host ceiling widened")
	}
	relayCurrent := true
	c := build(true)
	if !c.ConfigureBaiduRelayedMode("timed", binding, func() bool { return relayCurrent }) {
		t.Fatal("mode unavailable")
	}
	leaseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, e := c.reader("fixture-token")
	if e != nil {
		t.Fatal(e)
	}
	revision := strings.Repeat("c", 64)
	c.lease = &browserLease{owner: "owner", ctx: leaseCtx, cancel: cancel, reader: r, expires: time.Now().Add(time.Minute), baiduDisconnectRevision: revision}
	source, e := c.BindBaiduScheduledUpload("owner", "/approved")
	if e != nil || !source.Active() {
		t.Fatal("original binding", e)
	}
	stored := 0
	persist := func(b string, retire func()) bool {
		stored++
		if b != binding || leaseCtx.Err() != nil {
			t.Fatal("wrong starting custody")
		}
		retire()
		if leaseCtx.Err() == nil {
			t.Fatal("old owner was not revoked before write")
		}
		return true
	}
	if stopped, applied := c.ChangeBaiduRelayedMode("other", revision, "timed", "manual", persist); stopped || applied || stored != 0 {
		t.Fatal("wrong owner affected old lease")
	}
	relayCurrent = false
	if stopped, _ := c.ChangeBaiduRelayedMode("owner", revision, "timed", "manual", persist); stopped || stored != 0 || !source.Active() {
		t.Fatal("moved relay was accepted or old lease affected")
	}
	relayCurrent = true
	if stopped, applied := c.ChangeBaiduRelayedMode("owner", revision, "timed", "manual", func(string, func()) bool { return false }); stopped || applied ||
		!source.Active() || c.BaiduSetupStatus("owner").Mode != "managed-sync" {
		t.Fatal("pre-retirement refusal changed the original grant or confirmed mode")
	}
	if stopped, applied := c.ChangeBaiduRelayedMode("owner", revision, "timed", "manual", persist); !stopped || !applied || stored != 1 || source.Active() || c.Status("owner").BaiduScheduleUpload {
		t.Fatal("old source retained or timed still enabled")
	}
	if stopped, _ := c.ChangeBaiduRelayedMode("owner", revision, "manual", "timed", persist); stopped || stored != 1 {
		t.Fatal("spent grant reused")
	}

	renew := func(revision string) {
		ctx, end := context.WithCancel(context.Background())
		t.Cleanup(end)
		c.lease = &browserLease{owner: "owner", ctx: ctx, cancel: end, reader: r, expires: time.Now().Add(time.Minute), baiduDisconnectRevision: revision}
	}
	uncertain := strings.Repeat("d", 64)
	renew(uncertain)
	if retired, applied := c.ChangeBaiduRelayedMode("owner", uncertain, "manual", "timed", func(_ string, retire func()) bool {
		retire()
		return false
	}); !retired || applied {
		t.Fatal("unknown persistence should retire exactly the current grant")
	}
	if got := c.BaiduSetupStatus("owner"); got.Mode != "mode-change-unconfirmed" || got.SettingsEditable {
		t.Fatal("a safety pause was exposed as an editable, settled mode", got)
	}
	next := strings.Repeat("e", 64)
	renew(next)
	if got := c.BaiduSetupStatus("owner"); got.Mode != "mode-change-unconfirmed" || got.SettingsEditable || got.Consent != "connected" {
		t.Fatal("new authorization must not make disputed settings editable", got)
	}
	if retired, applied := c.ChangeBaiduRelayedMode("owner", next, "manual", "timed", func(string, func()) bool {
		t.Fatal("unconfirmed persistence attempted another write")
		return false
	}); retired || applied || c.Status("owner").BaiduScheduleUpload {
		t.Fatal("unconfirmed persistence restored scheduled upload or retired the new grant")
	}
	restarted := build(true)
	if !restarted.ConfigureBaiduRelayedMode("timed", binding, func() bool { return true }) ||
		!restarted.BaiduSetupStatus("owner").SettingsEditable || restarted.BaiduSetupStatus("owner").Mode != "managed-sync" {
		t.Fatal("separately validated startup mode did not restore configuration")
	}
}
