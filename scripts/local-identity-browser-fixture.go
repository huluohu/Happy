//go:build ignore

// Disposable synthetic states for non-sensitive guide verification only.
// Excluded from product builds; no browser credential entry is automated.
package main

import (
	"context"
	"errors"
	"flag"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"time"
)

func fence(g *core.Gateway, dir string) error {
	p, e := g.AuthenticateIdentity("guide-owner", "synthetic guide isolated native fixture", "synthetic-guide-seed")
	if e != nil {
		return e
	}
	plan, e := g.Preview(p, core.Spec{Name: "guide-disabled", Listen: "127.0.0.1:22091", Target: "127.0.0.1:23091", Enabled: false})
	if e != nil {
		return e
	}
	if e = os.Rename(dir, dir+"-moved"); e != nil {
		return e
	}
	_, writeErr := g.Execute(p, plan.ID, "synthetic-guide-fence")
	if e = os.Rename(dir+"-moved", dir); e != nil {
		return e
	}
	if writeErr == nil || g.AuthenticationMode() != "recovery" {
		return errors.New("fixture did not enter recovery")
	}
	return nil
}
func main() {
	kind := flag.String("kind", "enrolled", "bootstrap, enrolled or recovery synthetic guide state")
	flag.Parse()
	if *kind != "bootstrap" && *kind != "enrolled" && *kind != "recovery" {
		log.Fatal("invalid fixture kind")
	}
	dir, e := os.MkdirTemp("", "happy-local-guide-")
	if e != nil {
		log.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = os.Chmod(dir, 0700); e != nil {
		log.Fatal(e)
	}
	path := filepath.Join(dir, "state.json")
	if *kind != "bootstrap" {
		policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"synthetic guide only","license":"CC0 test","entries":["synthetic blocked fixture value"]}`))
		if e != nil {
			log.Fatal(e)
		}
		local, e := core.OpenLocalIdentity(path, policy)
		if e != nil {
			log.Fatal(e)
		}
		plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "guide-owner", DisplayName: "Synthetic guide owner"}, "synthetic guide isolated native fixture")
		if e != nil {
			log.Fatal(e)
		}
		if _, e = local.Execute(plan.ID, true); e != nil {
			log.Fatal(e)
		}
		local.Close()
	}
	g, e := core.Open(path)
	if e != nil {
		log.Fatal(e)
	}
	defer g.Close()
	if *kind == "recovery" {
		if e = fence(g, dir); e != nil {
			log.Fatal(e)
		}
	}
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		log.Fatal(e)
	}
	host := &http.Server{Addr: "127.0.0.1:16677", Handler: server.New(g, "synthetic-guide-bootstrap-fixture-only-2026", "127.0.0.1:16677", assets), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		host.Shutdown(shutdown)
	}()
	log.Printf("disposable local guide fixture kind=%s actual mode=%s at127.0.0.1:16677", *kind, g.AuthenticationMode())
	if e = host.ListenAndServe(); e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
