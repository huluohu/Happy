//go:build ignore

// Isolated synthetic enrolled-login browser fixture; excluded from product builds.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func main() {
	dir, e := os.MkdirTemp("", "happy-enrolled-browser-")
	if e != nil {
		log.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	g, e := core.Open(path)
	if e != nil {
		log.Fatal(e)
	}
	g.Close()
	// This allow policy is synthetic-fixture-only, never a production password policy.
	passwords := identity.NewPasswords(func(string) (bool, error) { return false, nil })
	verifier, e := passwords.Hash("synthetic browser owner fixture")
	if e != nil {
		log.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "演示管理员", Role: "owner"}, verifier)
	if e != nil {
		log.Fatal(e)
	}
	reader, e := passwords.Hash("synthetic browser reader fixture")
	if e != nil {
		log.Fatal(e)
	}
	readerAccount := identity.Account{Username: "fixture-reader", DisplayName: "演示访客", Role: "viewer"}
	if os.Getenv("HAPPY_FIXTURE_SCOPE") == "1" {
		readerAccount.Scoped = true
		readerAccount.ServiceNames = []string{"alpha", "beta"}
	}
	book, e = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: readerAccount, Verifier: reader})
	if e != nil {
		log.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		log.Fatal(e)
	}
	var state map[string]json.RawMessage
	if e = json.Unmarshal(raw, &state); e != nil {
		log.Fatal(e)
	}
	state["schema"] = json.RawMessage("3")
	state["identity"], e = book.MarshalPrivate()
	if e != nil {
		log.Fatal(e)
	}
	raw, e = json.Marshal(state)
	if e != nil {
		log.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		log.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		log.Fatal(e)
	}
	policyPath := filepath.Join(dir, "password-policy.json")
	if e = os.WriteFile(policyPath, []byte(`{"version":1,"source":"project synthetic browser fixtures only","license":"CC0 project test data","entries":["synthetic known blocked value"]}`), 0600); e != nil {
		log.Fatal(e)
	}
	policy, e := core.LoadAccountPolicy(policyPath)
	if e != nil {
		log.Fatal(e)
	}
	if os.Getenv("HAPPY_FIXTURE_NO_POLICY") == "1" {
		policy = nil
	}
	g, e = core.OpenWithOptions(path, core.OpenOptions{PasswordPolicy: policy})
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	if os.Getenv("HAPPY_FIXTURE_SCOPE") == "1" {
		p, err := g.AuthenticateIdentity("fixture-owner", "synthetic browser owner fixture", "synthetic-fixture-seed-session")
		if err != nil {
			log.Fatal(err)
		}
		for i, name := range []string{"alpha", "beta"} {
			plan, err := g.Preview(p, core.Spec{Name: name, Listen: fmt.Sprintf("127.0.0.1:%d", 22000+i), Target: "127.0.0.1:23000", Enabled: false})
			if err != nil {
				log.Fatal(err)
			}
			if _, err = g.Execute(p, plan.ID, "synthetic-seed-"+name); err != nil {
				log.Fatal(err)
			}
		}
	}
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		log.Fatal(e)
	}
	if _, err := fs.Stat(assets, "index.html"); err != nil {
		log.Fatal("Web build incomplete; build frontend before starting the fixture.")
	}
	actual := server.New(g, "unused-synthetic-bootstrap-token", "127.0.0.1:16676", assets)
	var traceMu sync.Mutex
	trace := func(phase, path string) {
		traceMu.Lock()
		defer traceMu.Unlock()
		f, e := os.OpenFile(filepath.Join(dir, "auth.trace"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if e == nil {
			fmt.Fprintln(f, time.Now().UnixMilli(), phase, path)
			f.Close()
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode, _ := os.ReadFile(filepath.Join(dir, "mode"))
		kind := strings.TrimSpace(string(mode))
		if r.URL.Path == "/api/auth/mode" || r.URL.Path == "/api/login" || r.URL.Path == "/api/logout" || strings.HasPrefix(r.URL.Path, "/api/account/") || r.URL.Path == "/api/preview" {
			trace("begin", r.URL.Path)
			defer trace("end", r.URL.Path)
		}
		if r.URL.Path == "/api/account/sessions" && kind == "deny-sessions" && r.URL.Query().Get("accountId") != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"account_access_failed"}`))
			return
		}
		if r.URL.Path == "/api/auth/mode" && kind == "forget-intent" {
			http.SetCookie(w, &http.Cookie{Name: "happy-login-intent", Value: "", Path: "/api", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(503)
			return
		}
		if (r.URL.Path == "/api/auth/mode" && kind == "delay-mode") || (r.URL.Path == "/api/login" && kind == "delay-login") {
			time.Sleep(3 * time.Second)
		}
		if r.URL.Path == "/api/auth/mode" && kind == "deny-mode" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"login_unavailable"}`))
			return
		}

		if r.URL.Path == "/api/preview" && kind == "delay-root-preview" {
			buffer := httptest.NewRecorder()
			actual.ServeHTTP(buffer, r)
			time.Sleep(6 * time.Second)
			for key, values := range buffer.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(buffer.Code)
			w.Write(buffer.Body.Bytes())
			return
		}
		if r.URL.Path == "/api/account/profile" && kind == "deny-profile" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"profile_request_failed"}`))
			return
		}
		if r.URL.Path == "/api/account/sessions-selective-preview" && kind == "delay-selective-preview" {
			time.Sleep(3 * time.Second)
		}
		if r.URL.Path == "/api/account/profile-preview" && kind == "delay-profile-preview" {
			time.Sleep(3 * time.Second)
		}
		if (r.URL.Path == "/api/account/profile-execute" && kind == "unknown-profile-reply") || (r.URL.Path == "/api/account/access-execute" && kind == "unknown-access-reply") || (r.URL.Path == "/api/account/scope-execute" && kind == "unknown-scope-reply") || (r.URL.Path == "/api/account/sessions-selective-execute" && kind == "unknown-selective-reply") || (r.URL.Path == "/api/account/sessions-execute" && kind == "unknown-sessions-reply") || (r.URL.Path == "/api/account/credential-execute" && kind == "unknown-credential-reply") {
			buffer := httptest.NewRecorder()
			actual.ServeHTTP(buffer, r)
			if buffer.Code == 200 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(503)
				w.Write([]byte(`{"code":"outcome_unknown"}`))
				return
			}
			for key, values := range buffer.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(buffer.Code)
			w.Write(buffer.Body.Bytes())
			return
		}
		if r.URL.Path == "/api/state" && kind == "delay-state" {
			time.Sleep(2 * time.Second)
		}
		actual.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: "127.0.0.1:16676", Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("isolated enrolled fixture: %s", dir)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	if e = srv.ListenAndServe(); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
