//go:build file_browser_journey

package server

// An opt-in, owned browser qualification process. Only inherited pipes control
// its lifetime; it adds no product route, switch, adapter or persistent setting.
import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestFileBrowserJourneyFixture(t *testing.T) {
	if os.Getenv("HAPPY_FILE_JOURNEY") != "1" {
		t.Skip("owned journey driver only")
	}
	root, assets := os.Getenv("HAPPY_FILE_JOURNEY_ROOT"), os.Getenv("HAPPY_FILE_JOURNEY_ASSETS")
	if !filepath.IsAbs(root) || !filepath.IsAbs(assets) || !strings.HasPrefix(root, filepath.Join(os.TempDir(), "happy-file-journey-")) {
		t.Fatal("owned absolute paths required")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("owned private root required")
	}
	path := filepath.Join(root, "state.json")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		v, err := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
		if err != nil {
			t.Fatal(err)
		}
		book, err := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Owned synthetic owner", Role: "owner"}, v)
		if err != nil {
			t.Fatal(err)
		}
		book, err = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "fixture-other", DisplayName: "Other synthetic owner", Role: "owner"}, Verifier: v})
		if err != nil {
			t.Fatal(err)
		}
		private, err := book.MarshalPrivate()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"schema": 3, "version": 0, "appliedVersion": 0, "writeBlocked": false, "services": []any{}, "snapshots": []any{}, "jobs": []any{}, "audit": []any{}, "runtime": map[string]string{}, "idempotencyKeys": map[string]string{}, "identity": json.RawMessage(private)})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	address := os.Getenv("HAPPY_FILE_JOURNEY_ADDRESS")
	if address == "" {
		address = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("literal loopback required")
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	g, err := core.OpenWithOptions(path, core.OpenOptions{ManagementHost: "127.0.0.1", ManagementPort: port})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	actual := New(g, "unused-synthetic-bootstrap", listener.Addr().String(), os.DirFS(assets))
	srv := &http.Server{Handler: actual, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	pipe := os.NewFile(3, "owned-journey-ready")
	if pipe == nil {
		t.Fatal("private readiness pipe required")
	}
	defer pipe.Close()
	if err := json.NewEncoder(pipe).Encode(map[string]any{"origin": "http://" + listener.Addr().String(), "pid": os.Getpid()}); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() && scanner.Text() != "stop" {
		t.Fatal("unknown private control")
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("Owned file journey server stopping")
}
