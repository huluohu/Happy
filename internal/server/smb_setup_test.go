package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

type smbSetupHTTPFixture struct {
	executed       atomic.Int32
	waiting        bool
	actor, session string
	review         core.NativeSMBSetupReview
	view           core.NativeSMBSetupView
}

func (m *smbSetupHTTPFixture) SMBSetupView(core.Principal) (core.NativeSMBSetupView, error) {
	return m.view, nil
}
func (m *smbSetupHTTPFixture) SMBSetupReview(p core.Principal, rev int) (core.NativeSMBSetupReview, error) {
	if rev != m.review.Revision || (rev == 0 && m.view.State != "ready") || (rev == 1 && m.view.State != "legacy") {
		return core.NativeSMBSetupReview{}, fmt.Errorf("smb_setup_conflict")
	}
	m.actor, m.session, m.waiting = p.Actor, p.Session, true
	return m.review, nil
}
func (m *smbSetupHTTPFixture) SMBSetupConfirm(_ context.Context, p core.Principal, rev int, id string) (core.NativeSMBSetupView, error) {
	if rev != 0 || !m.waiting || m.actor != p.Actor || m.session != p.Session || id != m.review.ReviewID {
		return core.NativeSMBSetupView{}, fmt.Errorf("smb_setup_conflict")
	}
	m.waiting = false
	m.executed.Add(1)
	m.view = core.NativeSMBSetupView{State: "saved", Revision: 1, Port: 14445}
	return m.view, nil
}

func (m *smbSetupHTTPFixture) SMBSetupMigrateDedicated(_ context.Context, p core.Principal, rev int, id string) (core.NativeSMBSetupView, error) {
	if rev != 1 || m.view.State != "legacy" || !m.review.DedicatedMigration ||
		!m.waiting || p.Actor != m.actor || p.Session != m.session || id != m.review.ReviewID {
		return core.NativeSMBSetupView{}, fmt.Errorf("smb_setup_conflict")
	}
	m.waiting = false
	m.executed.Add(1)
	m.view = core.NativeSMBSetupView{State: "saved", Revision: 1, Port: m.view.Port}
	return m.view, nil
}

func TestSMBSetupNonStartingOwnerHTTPS(t *testing.T) {
	base := enrolledFixture(t, identity.Account{Username: "limited-owner", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"demo"}})
	ts := httptest.NewUnstartedServer(nil)
	s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	absent := httptest.NewRecorder()
	s.serveNativeSMBSetup(absent, httptest.NewRequest("GET", "https://example.invalid"+managedSMBSetupPath, nil))
	if absent.Code != 404 || absent.Body.String() != `{"code":"smb_setup_unavailable"}` {
		t.Fatal(absent.Code, absent.Body.String())
	}
	m := &smbSetupHTTPFixture{review: core.NativeSMBSetupReview{ReviewID: strings.Repeat("a", 48), Port: 14445, Expires: time.Now().Add(time.Minute)}, view: core.NativeSMBSetupView{State: "ready", Port: 14445}}
	if !s.ConfigureNativeSMBSetup(m) {
		t.Fatal("setup not admitted")
	}
	ts.Config.Handler = s
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
	f.login(t, "fixture-owner")
	get := func(path string) fileHTTPReply {
		return f.command(t, path, "", func(r *http.Request) { r.Method = http.MethodGet })
	}
	if r := get(managedSMBSetupPath); r.status != 200 || string(r.body) != `{"state":"ready","revision":0,"port":14445}` {
		t.Fatal(r.status, string(r.body))
	}
	for _, h := range []string{"X-Happy-Owner", "X-Happy-Session", "Origin"} {
		r := f.command(t, managedSMBSetupPath+"/review", `{"revision":0}`, func(r *http.Request) { r.Header.Del(h) })
		if r.status != 403 {
			t.Fatal(h, r.status)
		}
	}
	for _, body := range []string{`{}`, `{"revision":0,"revision":0}`, `{"revision":0,"credential":"/private"}`} {
		r := f.command(t, managedSMBSetupPath+"/review", body, nil)
		if r.status != 400 {
			t.Fatal(r.status)
		}
	}
	f.login(t, "limited-owner")
	if r := get(managedSMBSetupPath); r.status != 403 {
		t.Fatal(r.status)
	}
	f.login(t, "fixture-owner")
	preview := f.command(t, managedSMBSetupPath+"/review", `{"revision":0}`, nil)
	var reviewed core.NativeSMBSetupReview
	if preview.status != 200 || json.Unmarshal(preview.body, &reviewed) != nil || reviewed.ReviewID != m.review.ReviewID {
		t.Fatal(preview.status, string(preview.body))
	}
	payload := fmt.Sprintf(`{"revision":0,"reviewId":%q,"confirm":true}`, reviewed.ReviewID)
	if nop := f.command(t, managedSMBSetupPath+"/confirm", strings.Replace(payload, "true", "false", 1), nil); nop.status != 400 {
		t.Fatal(nop.status)
	}
	if ack := f.command(t, managedSMBSetupPath+"/confirm", payload, nil); ack.status != 200 {
		t.Fatal(ack.status, string(ack.body))
	}
	if r := get(managedSMBSetupPath); r.status != 200 || string(r.body) != `{"state":"saved","revision":1,"port":14445}` {
		t.Fatal(r.status, string(r.body))
	}
	if again := f.command(t, managedSMBSetupPath+"/confirm", payload, nil); again.status != 409 {
		t.Fatal(again.status)
	}
	if m.executed.Load() != 1 {
		t.Fatal("save dispatched more than once")
	}
	if status := get(managedSMBStatusPath); status.status != 200 || strings.Contains(string(status.body), `"listening":true`) {
		t.Fatal(status.status, string(status.body))
	}

	// Test the actual closed HTTPS transport and exclusively its explicit
	// migration operation; the mounted custody transaction has its own witness.
	m.view.State = "legacy"
	m.review = core.NativeSMBSetupReview{Revision: 1, ReviewID: strings.Repeat("b", 48), Port: 14445, Expires: time.Now().Add(time.Minute), DedicatedMigration: true}
	if v := get(managedSMBSetupPath); v.status != 200 || !strings.Contains(string(v.body), `"state":"legacy"`) {
		t.Fatal(v.status, string(v.body))
	}
	if v := f.command(t, managedSMBSetupPath+"/review", `{"revision":1}`, nil); v.status != 200 || !strings.Contains(string(v.body), `"dedicatedMigration":true`) {
		t.Fatal(v.status, string(v.body))
	}
	migration := fmt.Sprintf(`{"revision":1,"reviewId":%q,"confirm":true,"confirmDedicatedMigration":true}`, m.review.ReviewID)
	if v := f.command(t, managedSMBSetupPath+"/confirm", strings.Replace(migration, `,"confirmDedicatedMigration":true`, "", 1), nil); v.status != 400 {
		t.Fatal("ordinary confirm dispatched migration", v.status)
	}
	if v := f.command(t, managedSMBSetupPath+"/confirm", migration, func(r *http.Request) { r.Header.Del("X-Happy-Owner") }); v.status != 403 {
		t.Fatal("migration without owner header", v.status)
	}
	if v := f.command(t, managedSMBSetupPath+"/confirm", migration, nil); v.status != 200 || !strings.Contains(string(v.body), `"state":"saved"`) {
		t.Fatal(v.status, string(v.body))
	}
	if v := f.command(t, managedSMBSetupPath+"/confirm", migration, nil); v.status != 409 || m.executed.Load() != 2 {
		t.Fatal("replayed HTTPS migration", v.status)
	}
	if v := get(managedSMBStatusPath); v.status != 200 || strings.Contains(string(v.body), `"listening":true`) {
		t.Fatal("migration launched a listener", v.status, string(v.body))
	}
}
