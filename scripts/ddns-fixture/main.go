// This executable is an opt-in, synthetic loopback browser test harness.
// It is not imported by cmd/happy and never talks to public DNS.
package main

import (
	"context"
	"flag"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
	"happy.local/happy/internal/testfixture"
	"happy.local/happy/web"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func main() {
	data := flag.String("data", "/tmp/happy-ddns-browser", "isolated synthetic test state")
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
	provider := testfixture.NewDDNSProvider()
	fixture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := os.ReadFile(filepath.Join(*data, "mode"))
		mode := strings.TrimSpace(string(raw))
		switch mode {
		case "", "lost", "reject", "wrong-records", "hello":
			provider.Fault(mode)
		default:
			provider.Fault("hello")
		}
		provider.ServeHTTP(w, r)
	})
	hosts := []*http.Server{{Addr: "127.0.0.1:16673", Handler: server.New(g, "happy-ddns-synthetic-browser-test-only-2026", "127.0.0.1:16673", assets)}, {Addr: "127.0.0.1:16674", Handler: fixture}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var wg sync.WaitGroup
	for _, host := range hosts {
		host.ReadHeaderTimeout = 2 * time.Second
		host.ReadTimeout = 4 * time.Second
		host.WriteTimeout = 5 * time.Second
		host.IdleTimeout = 10 * time.Second
		host.MaxHeaderBytes = 4096
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := host.ListenAndServe(); e != nil && e != http.ErrServerClosed {
				log.Print(e)
				stop()
			}
		}()
	}
	log.Print("synthetic DDNS browser fixture: loopback16673; synthetic provider16674; no public DNS")
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, host := range hosts {
		host.Shutdown(shutdown)
	}
	wg.Wait()
}
