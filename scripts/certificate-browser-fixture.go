//go:build ignore

// Test-only fault transport around the actual gateway/API. Never in product builds.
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
	data := flag.String("data", "/tmp/happy-certificate-fault-browser", "isolated synthetic state")
	flag.Parse()
	g, e := core.Open(filepath.Join(*data, "state.json"))
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		log.Fatal(e)
	}
	actual := server.New(g, "happy-public-synthetic-browser-test-only-2026", "127.0.0.1:16668", assets)
	modeFile := filepath.Join(*data, "mode")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modeBytes, _ := os.ReadFile(modeFile)
		mode := strings.TrimSpace(string(modeBytes))
		if mode == "deny-next-state" && r.URL.Path == "/api/state" {
			os.Remove(modeFile)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"request_failed"}`))
			return
		}
		if (mode == "stale-preview" && r.URL.Path == "/api/certificates/restore-preview") || (mode == "lost-execute-response" && r.URL.Path == "/api/execute") {
			os.Remove(modeFile)
			buffer := httptest.NewRecorder()
			actual.ServeHTTP(buffer, r)
			if buffer.Code == 200 && mode == "stale-preview" {
				p := core.Principal{Actor: "synthetic-fixture", Session: "synthetic-fixture", Role: "owner"}
				plan, e := g.Preview(p, core.Spec{Kind: "tcp", Name: "synthetic-concurrent-marker", Listen: "127.0.0.1:18882", Target: "127.0.0.1:19882", Enabled: false})
				if e == nil {
					_, e = g.Execute(p, plan.ID, core.NewID())
				}
				if e != nil {
					log.Print(e)
				}
				time.Sleep(2 * time.Second)
			}
			if buffer.Code == 200 && mode == "lost-execute-response" {
				os.WriteFile(modeFile, []byte("deny-next-state"), 0600)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(503)
				w.Write([]byte(`{"code":"outcome_unknown"}`))
				return
			}
			for k, v := range buffer.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(buffer.Code)
			w.Write(buffer.Body.Bytes())
			return
		}
		actual.ServeHTTP(w, r)
	})
	host := &http.Server{Addr: "127.0.0.1:16668", Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		host.Shutdown(c)
	}()
	log.Print("synthetic certificate transport fixture at loopback16668")
	if e = host.ListenAndServe(); e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
