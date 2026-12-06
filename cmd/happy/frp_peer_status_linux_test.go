//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFRPPeerOwnsStatusSlot(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	p := frpPeer{role: "visitor", statusDir: d}
	r, err := openFRPPeerReporter(p)
	if err != nil {
		t.Fatal(err)
	}
	if dup, err := openFRPPeerReporter(p); err == nil {
		dup.close()
		t.Fatal("another writer took the slot")
	}
	r.close()
	r, err = openFRPPeerReporter(p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
}

func TestFRPPeerProbeChecksExactBoundedLoopbackResponse(t *testing.T) {
	for _, tc := range []struct {
		kind string
		pass bool
	}{
		{"ok", true}, {"changed", false}, {"redirect", false}, {"oversize", false}, {"encoded", false}, {"empty", false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var unexpected atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/happy-frp-readiness" || r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					unexpected.Add(1)
					return
				}
				switch tc.kind {
				case "redirect":
					http.Redirect(w, r, "/unapproved", 302)
				case "oversize":
					fmt.Fprint(w, strings.Repeat("x", 2049))
				case "encoded":
					w.Header().Set("Content-Encoding", "gzip")
					fmt.Fprint(w, "owned probe")
				case "ok":
					fmt.Fprint(w, "owned probe")
				case "changed":
					fmt.Fprint(w, "owned probe\n")
				}
			}))
			defer srv.Close()
			got := frpPeerProbe(context.Background(), srv.Listener.Addr().(*net.TCPAddr).Port, fmt.Sprintf("%x", sha256.Sum256([]byte("owned probe"))))
			if got != tc.pass || unexpected.Load() != 0 {
				t.Fatalf("probe=%v unexpected requests=%d", got, unexpected.Load())
			}
		})
	}
}
