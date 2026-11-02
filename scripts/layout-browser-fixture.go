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
	"net"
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
	managementHost := "127.0.0.1"
	if os.Getenv("HAPPY_FIXTURE_LOCALHOST_REALM") == "1" {
		managementHost = "localhost"
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:16679")
	if e != nil {
		log.Fatal(e)
	}
	defer listener.Close()
	dir, cleanup, e := fixtureDirectory()
	if e != nil {
		log.Fatal(e)
	}
	defer cleanup()
	path := filepath.Join(dir, "state.json")
	policyPath := filepath.Join(dir, "password-policy.json")
	_, statErr := os.Lstat(path)
	fresh := os.IsNotExist(statErr)
	if statErr != nil && !fresh {
		log.Fatal(statErr)
	}
	if fresh {
		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() != ".happy-test-only" {
				log.Fatal("synthetic fixture directory is not empty")
			}
		}
	}
	var g *core.Gateway
	if fresh {
		g, e = core.OpenWithOptions(path, core.OpenOptions{ManagementPort: 16679, ManagementHost: managementHost})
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
		book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "隔离演示管理员", Role: "owner"}, verifier)
		if e != nil {
			log.Fatal(e)
		}
		reader, e := passwords.Hash("synthetic browser reader fixture")
		if e != nil {
			log.Fatal(e)
		}
		readerAccount := identity.Account{Username: "fixture-reader", DisplayName: "隔离演示访客", Role: "viewer"}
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
		if e = os.WriteFile(policyPath, []byte(`{"version":1,"source":"project synthetic browser fixtures only","license":"CC0 project test data","entries":["synthetic known blocked value"]}`), 0600); e != nil {
			log.Fatal(e)
		}
	}
	policy, e := core.LoadAccountPolicy(policyPath)
	if e != nil {
		log.Fatal(e)
	}
	if os.Getenv("HAPPY_FIXTURE_NO_POLICY") == "1" {
		policy = nil
	}
	g, e = core.OpenWithOptions(path, core.OpenOptions{PasswordPolicy: policy, ManagementPort: 16679, ManagementHost: managementHost})
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	if _, err := g.AuthenticateIdentity("fixture-owner", "synthetic browser owner fixture", "synthetic-fixture-restart-check"); err != nil {
		log.Fatal("directory is not an existing synthetic fixture")
	}
	if fresh {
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
		// Actual gateway seed, project-authored XDB fixtures only; no external source.
		p, e := g.AuthenticateIdentity("fixture-owner", "synthetic browser owner fixture", "synthetic-layout-seed")
		if e != nil {
			log.Fatal(e)
		}
		for i, name := range []string{"documentation-v4", "documentation-v6"} {
			family := "v4"
			if i == 1 {
				family = "v6"
			}
			bytes, err := os.ReadFile(filepath.Join("internal/core/testdata/ipdb", family+".xdb"))
			if err != nil {
				log.Fatal(err)
			}
			plan, err := g.PreviewIPDatabase(p, name, "隔离演示 · 项目合成 XDB", "CC0-1.0 · Happy test data", bytes, i+1)
			if err != nil {
				log.Fatal(err)
			}
			if _, err = g.Execute(p, plan.ID, "layout-seed-"+name); err != nil {
				log.Fatal(err)
			}
		}
		if os.Getenv("HAPPY_FIXTURE_PROXY_HOST_LEGACY") == "1" {
			plan, err := g.Preview(p, core.Spec{Name: "legacy-host-fixture", Kind: "http", Listen: "127.0.0.1:18088", Target: "127.0.0.1:19090", Enabled: false})
			if err != nil {
				log.Fatal(err)
			}
			if _, err = g.Execute(p, plan.ID, "synthetic-legacy-host-seed"); err != nil {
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
	actual := server.New(g, "unused-synthetic-bootstrap-token", managementHost+":16679", assets)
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
		if r.URL.Path == "/health/ready" {
			w.Header().Set("X-Happy-Test-Instance", filepath.Base(dir))
		}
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
	srv := &http.Server{Addr: "127.0.0.1:16679", Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("isolated enrolled fixture: %s", dir)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	fmt.Fprintln(os.Stdout, "HAPPY_SYNTHETIC_READY "+dir)
	if e = srv.Serve(listener); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}

// Test-only persistence is opt-in, private and marked. The default fixture
// retains its original create/delete behavior; no product endpoint uses this.
func fixtureDirectory() (string, func(), error) {
	dir := os.Getenv("HAPPY_FIXTURE_PERSIST_DIR")
	if dir == "" {
		p, e := os.MkdirTemp("", "happy-layout-browser-")
		return p, func() {
			if e == nil {
				os.RemoveAll(p)
			}
		}, e
	}
	if !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "happy-m02-acceptance-") {
		return "", nil, fmt.Errorf("synthetic fixture directory prefix required")
	}
	resolved, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return "", nil, e
	}
	tempRoot, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return "", nil, e
	}
	relative, e := filepath.Rel(tempRoot, resolved)
	if e != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", nil, fmt.Errorf("synthetic fixture must remain in temporary storage")
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", nil, fmt.Errorf("private synthetic fixture directory required")
	}
	marker := filepath.Join(dir, ".happy-test-only")
	info, e = os.Lstat(marker)
	magic := "happy-m02-synthetic-v1\n"
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(magic)) {
		return "", nil, fmt.Errorf("synthetic fixture marker required")
	}
	b, e := os.ReadFile(marker)
	if e != nil || string(b) != magic {
		return "", nil, fmt.Errorf("synthetic fixture marker invalid")
	}
	return dir, func() {}, nil
}
