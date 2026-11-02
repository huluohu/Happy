//go:build ignore

// Test-only loopback host. Public synthetic fixture data and injected failures;
// not embedded in product binaries or exported as product APIs.
package main

import (
	"context"
	"flag"
	"happy.local/happy/internal/core"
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
	"time"
)

func main() {
	data := flag.String("data", "/tmp/happy-ipdb-browser", "disposable synthetic fixture directory")
	flag.Parse()
	base := *data
	os.MkdirAll(base, 0700)
	g, e := core.Open(filepath.Join(base, "state.json"))
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		log.Fatal(e)
	}
	actual := server.New(g, "happy-local-test-only-credential-2026", "127.0.0.1:16666", assets)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ipdb/restore-preview" {
			control := filepath.Join(base, "stale-restore-preview")
			if _, e := os.Stat(control); e == nil {
				os.Remove(control)
				buffer := httptest.NewRecorder()
				actual.ServeHTTP(buffer, r)
				if buffer.Code == 200 {
					p := core.Principal{Actor: "synthetic-fixture", Session: "fixture-session", Role: "owner"}
					plan, e := g.Preview(p, core.Spec{Kind: "tcp", Name: "concurrent-marker", Listen: "127.0.0.1:18882", Target: "127.0.0.1:19882", Enabled: false})
					if e == nil {
						_, e = g.Execute(p, plan.ID, core.NewID())
					}
					if e != nil {
						log.Print(e)
					}
					time.Sleep(2 * time.Second)
				}
				for key, values := range buffer.Header() {
					w.Header()[key] = values
				}
				w.WriteHeader(buffer.Code)
				w.Write(buffer.Body.Bytes())
				return
			}
		}

		if r.URL.Path == "/api/state" {
			flag := filepath.Join(base, "deny-next-state")
			if _, e := os.Stat(flag); e == nil {
				os.Remove(flag)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				w.Write([]byte(`{"code":"unauthorized"}`))
				return
			}
		}

		if r.URL.Path == "/api/execute" || r.URL.Path == "/api/ipdb/preview" || r.URL.Path == "/api/state" {
			flag := filepath.Join(base, "inject")
			data, _ := os.ReadFile(flag)
			mode := strings.TrimSpace(string(data))
			if mode == "delay-execute" && r.URL.Path == "/api/execute" {
				os.Remove(flag)
				log.Print("fixture: delaying execute 20s")
				time.Sleep(20 * time.Second)
			}
			if mode == "deny-preview" && r.URL.Path == "/api/ipdb/preview" || mode == "deny-state" && r.URL.Path == "/api/state" {
				os.Remove(flag)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				w.Write([]byte(`{"code":"unauthorized"}`))
				return
			}
		}
		actual.ServeHTTP(w, r)
	})
	s := &http.Server{Addr: "127.0.0.1:16666", Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.Shutdown(c)
	}()
	log.Print("synthetic IPDB browser fixture ready at loopback 16666")
	if e = s.ListenAndServe(); e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
