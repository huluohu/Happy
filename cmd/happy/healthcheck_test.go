package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHealthProbeRejectsWrongStatusBodyAndRedirect(t *testing.T) {
	// A container that waits for its first owner is serving; only its mode differs.
	for _, kind := range []string{"ready", "setup", "not-ready", "wrong", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/health/ready" || r.Method != "GET" {
					t.Error("wrong probe")
				}
				switch kind {
				case "ready":
					fmt.Fprintln(w, `{"status":"ready"}`)
				case "setup":
					fmt.Fprintln(w, `{"status":"setup"}`)
				case "not-ready":
					w.WriteHeader(503)
				case "wrong":
					fmt.Fprint(w, `{"status":"ready","secret":"unexpected"}`)
				case "oversize":
					fmt.Fprint(w, strings.Repeat("x", 129))
				}
			}))
			defer s.Close()
			e := checkManagementHealth(strings.TrimPrefix(s.URL, "http://"))
			if (e == nil) != (kind == "ready" || kind == "setup") {
				t.Fatal(kind, e)
			}
		})
	}
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1); fmt.Fprint(w, `{"status":"ready"}`) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer redirect.Close()
	if checkManagementHealth(strings.TrimPrefix(redirect.URL, "http://")) == nil || followed.Load() != 0 {
		t.Fatal("redirect followed")
	}
	for _, address := range []string{"example.com:16666", "0.0.0.0:16666", "127.0.0.1:80"} {
		if checkManagementHealth(address) == nil {
			t.Fatal("unsafe probe", address)
		}
	}
}

func TestHealthcheckActualBinaryDoesNotCreateStateOrAcceptLifecycleFlags(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "happy-health-probe")
	if raw, e := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", binary, ".").CombinedOutput(); e != nil {
		t.Fatal(e, string(raw))
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, `{"status":"ready"}`) }))
	defer s.Close()
	folder := t.TempDir()
	run := exec.Command(binary, "-healthcheck", "-listen", strings.TrimPrefix(s.URL, "http://"))
	run.Dir = folder
	if raw, e := run.CombinedOutput(); e != nil || len(raw) != 0 {
		t.Fatal("probe failed or exposed response", e, string(raw))
	}
	for _, extra := range [][]string{{"-data", "uncreated"}, {"-identity-action", "initialize"}, {"-identity-action="}, {"-recovery-inspect="}, {"-container-bind", "0.0.0.0:16666"}} {
		args := append([]string{"-healthcheck"}, extra...)
		run = exec.Command(binary, args...)
		run.Dir = folder
		raw, e := run.CombinedOutput()
		if e == nil || !bytes.Contains(raw, []byte("healthcheck_conflict")) {
			t.Fatal("mixed mode", e, string(raw))
		}
	}
	entries, e := os.ReadDir(folder)
	if e != nil || len(entries) != 0 {
		t.Fatal("probe created runtime state", e)
	}
}
