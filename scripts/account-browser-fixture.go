//go:build ignore

// Isolated browser transport fixture. Never compiled into cmd/happy.
package main

import (
	"context"
	"encoding/json"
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
	data := flag.String("data", "/tmp/happy-account-entry-browser", "isolated synthetic state")
	flag.Parse()
	if e := os.MkdirAll(*data, 0700); e != nil {
		log.Fatal(e)
	}
	g, e := core.Open(filepath.Join(*data, "state.json"))
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		log.Fatal(e)
	}
	actual := server.New(g, "happy-account-entry-browser-fixture-only-2026", "127.0.0.1:16675", assets)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := os.ReadFile(filepath.Join(*data, "mode"))
		mode := strings.TrimSpace(string(raw))
		if r.URL.Path == "/api/logout" && mode == "deny-logout" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"request_failed"}`))
			return
		}
		if r.URL.Path == "/api/state" && mode == "delay-state" {
			buffer := httptest.NewRecorder()
			actual.ServeHTTP(buffer, r)
			time.Sleep(2 * time.Second)
			for key, values := range buffer.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(buffer.Code)
			w.Write(buffer.Body.Bytes())
			return
		}
		if r.URL.Path != "/api/account/me" {
			actual.ServeHTTP(w, r)
			return
		}
		if mode == "deny-profile" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			w.Write([]byte(`{"code":"account_profile_failed"}`))
			return
		}
		buffer := httptest.NewRecorder()
		actual.ServeHTTP(buffer, r)
		if buffer.Code == 200 && (mode == "long-label" || mode == "short-profile") {
			var value map[string]any
			if json.Unmarshal(buffer.Body.Bytes(), &value) == nil {
				if mode == "long-label" {
					value["identity"].(map[string]any)["label"] = "synthetic-long-account-label-" + strings.Repeat("x", 100)
				} else {
					value["session"].(map[string]any)["expiresAt"] = time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano)
				}
				buffer.Body.Reset()
				json.NewEncoder(buffer.Body).Encode(value)
			}
		}
		if mode == "delay-profile" {
			time.Sleep(2 * time.Second)
		}
		for key, values := range buffer.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(buffer.Code)
		w.Write(buffer.Body.Bytes())
	})
	host := &http.Server{Addr: "127.0.0.1:16675", Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		host.Shutdown(shutdown)
	}()
	log.Print("isolated account-entry browser fixture at loopback16675; synthetic token only")
	if e = host.ListenAndServe(); e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
