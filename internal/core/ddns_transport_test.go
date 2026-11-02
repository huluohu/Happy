package core

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDDNSFixtureWireStrictBoundsNoRedirectOrCredentialForwarding(t *testing.T) {
	var leaked atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
	defer trap.Close()
	t.Setenv("HTTP_PROXY", trap.URL)
	t.Setenv("ALL_PROXY", trap.URL)
	for _, fault := range []string{"valid", "trailing", "unknown-field", "compressed", "header", "body", "redirect", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("credential forwarded")
				}
				w.Header().Set("Content-Type", "application/json")
				body := `{"protocol":"happy-ddns-fixture-v1"}`
				switch fault {
				case "trailing":
					body += ` {}`
				case "unknown-field":
					body = `{"protocol":"happy-ddns-fixture-v1","private":"PRIVATE-SENTINEL"}`
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
				case "header":
					w.Header().Set("X-Large", strings.Repeat("x", 8192))
				case "body":
					body = strings.Repeat("x", 8193)
				case "redirect":
					w.Header().Set("Location", trap.URL)
					w.WriteHeader(302)
				case "timeout":
					select {
					case <-r.Context().Done():
						return
					case <-time.After(time.Second):
						return
					}
				}
				fmt.Fprint(w, body)
			}))
			defer destination.Close()
			wire := newDDNSWire(*fixtureSpec(strings.TrimPrefix(destination.URL, "http://")).DDNS)
			defer wire.transport.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			if got := wire.hello(ctx); got != (fault == "valid") {
				t.Fatalf("hello=%v for %s", got, fault)
			}
		})
	}
	if leaked.Load() != 0 {
		t.Fatal("redirect/proxy destination contacted", leaked.Load())
	}
}
