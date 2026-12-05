package core

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBusinessAuthCommittedGenerationSurvivesManagementLogout(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("synthetic")) }))
	defer up.Close()
	s := Spec{Name: "business", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Preview(p, s); e == nil {
		t.Fatal("ordinary preview bypassed stage")
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(p, plan.ID, "business-activate")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	b := g.businessAuthRuntimes[s.Name]
	if b == nil {
		t.Fatal("no committed runtime")
	}
	g.RevokeAccountSession(p)
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{}
	r.SetBasicAuth("visitor", "correct horse synthetic business password")
	_, release, ok := b.gate(httptest.NewRecorder(), r, s)
	release()
	if !ok {
		t.Fatal("management logout stopped committed service")
	}
	g.Close()
	if b.valid() {
		t.Fatal("process close kept auth runtime")
	}
}

func TestBusinessAuthUnknownNeverCommitsRuntime(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-after-%v", at, after), func(t *testing.T) {
				g, p := credentialGateway(t)
				up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				defer up.Close()
				s := Spec{Name: "business", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
				stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
				if e != nil {
					t.Fatal(e)
				}
				plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				if _, e = g.Execute(p, plan.ID, "auth-unknown"); e == nil {
					t.Fatal("fault not reported")
				}
				if !g.state.WriteBlocked || len(g.businessAuthRuntimes) != 0 {
					t.Fatal("unknown issued runtime")
				}
				if _, e = g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password"); e == nil {
					t.Fatal("unknown allowed restaging")
				}
				if _, e = g.Execute(p, plan.ID, "new-auth-key"); e == nil {
					t.Fatal("new key bypassed unknown")
				}
			})
		}
	}
}

type authExpiryWriter struct {
	base            stateWriter
	calls, expireAt int
	expire          func()
}

func (w *authExpiryWriter) Save(s diskState) error {
	w.calls++
	e := w.base.Save(s)
	if w.calls == w.expireAt {
		w.expire()
	}
	return e
}
func TestBusinessAuthRechecksManagementExpiryAtEverySaveBoundary(t *testing.T) {
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := credentialGateway(t)
			up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer up.Close()
			s := Spec{Name: "business", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
			stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
			if e != nil {
				t.Fatal(e)
			}
			plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
			if e != nil {
				t.Fatal(e)
			}
			now := g.now()
			g.writer = &authExpiryWriter{base: g.writer, expireAt: at, expire: func() { g.now = func() time.Time { return now.Add(31 * time.Minute) } }}
			job, e := g.Execute(p, plan.ID, "expiry-save")
			if e == nil && job.Status == "succeeded" {
				t.Fatal("expired uncommitted authority reported success")
			}
			if b := g.businessAuthRuntimes[s.Name]; b != nil && b.valid() {
				t.Fatal("expired stage published new generation")
			}
		})
	}
}

func TestBusinessAuthRejectsProxyRedirectAction(t *testing.T) {
	g, p := credentialGateway(t)
	s := redirectSpec(t, "http://127.0.0.1:19090/done", 302, "drop")
	if e := validate(s); e != nil {
		t.Fatal("invalid redirect fixture", e)
	}
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	if e := validate(s); e == nil {
		t.Fatal("redirect bypass accepted")
	}
	if _, e := g.Preview(p, s); e == nil {
		t.Fatal("unsupported auth redirect retained for restart")
	}
}

func TestBusinessAuthExpiryDoesNotStopUnrelatedCommittedService(t *testing.T) {
	for _, at := range []int{2, 3} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := credentialGateway(t)
			up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer up.Close()
			first := Spec{Name: "confirmed", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
			stage, e := g.StageBusinessAuth(p, first.Name, "visitor", "correct horse synthetic business password")
			if e != nil {
				t.Fatal(e)
			}
			plan, e := g.PreviewBusinessAuth(p, first, stage.ID)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(p, plan.ID, "confirmed-before-expiry"); e != nil {
				t.Fatal(e)
			}
			committed := g.businessAuthRuntimes[first.Name]
			second := first
			second.Name = "pending"
			second.Listen = freeAddress(t)
			stage, e = g.StageBusinessAuth(p, second.Name, "visitor", "correct horse synthetic business password")
			if e != nil {
				t.Fatal(e)
			}
			plan, e = g.PreviewBusinessAuth(p, second, stage.ID)
			if e != nil {
				t.Fatal(e)
			}
			now := g.now()
			g.writer = &authExpiryWriter{base: g.writer, expireAt: at, expire: func() { g.now = func() time.Time { return now.Add(31 * time.Minute) } }}
			_, _ = g.Execute(p, plan.ID, "pending-expired")
			if !committed.valid() || g.forwards[first.Name] == nil || !g.forwards[first.Name].healthy() {
				t.Fatal("pending authority expiry stopped unrelated committed service")
			}
		})
	}
}

func TestBusinessAuthPublicStateReportsRestartLock(t *testing.T) {
	g, p := credentialGateway(t)
	g.state.Schema = 16
	g.state.Services = []Spec{{Name: "locked", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090", Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	if state.Runtime["locked"] != "business_auth_locked" {
		t.Fatal("missing RAM not visible as locked", state.Runtime)
	}
}
