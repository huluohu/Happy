package main

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
)

func TestNativeACMEStartupMultiplicity(t *testing.T) {
	for _, name := range []string{"frontend-acme-profile", "management-acme-recover", "management-acme-renew-dns01", "management-acme-renew-http01", "management-acme-watch"} {
		t.Run(name, func(t *testing.T) {
			first, last := "first", "second"
			if name == "management-acme-watch" {
				first, last = "true", "false"
			}
			for _, v := range []string{first, last} {
				args := []string{"--" + name + "=" + first, "-" + name + "=" + v}
				if name == "management-acme-watch" {
					args[0] = "--" + name
				} else {
					args = []string{"--" + name, first, args[1]}
				}
				fs := flag.NewFlagSet("owned", flag.ContinueOnError)
				fs.SetOutput(io.Discard)
				cfg := bindNativeACMEStartup(fs)
				if err := fs.Parse(args); err != nil {
					t.Fatal(err)
				}
				if !cfg.duplicate {
					t.Errorf("accepted repeated %s", name)
				}
			}
		})
	}
}

func TestNativeACMEStartupSingleValues(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want nativeACMEStartup
	}{
		{nil, nativeACMEStartup{}},
		{[]string{"--management-acme-recover=manifest", "-management-acme-watch"}, nativeACMEStartup{recovery: "manifest", watch: true}},
		{[]string{"--management-acme-watch=false", "-management-acme-recover", "manifest", "--management-acme-renew-http01=bind"}, nativeACMEStartup{recovery: "manifest", http01: "bind"}},
		{[]string{"--management-acme-renew-dns01", "--management-acme-watch"}, nativeACMEStartup{dns01: "--management-acme-watch"}},
		{[]string{"--frontend-acme-profile=site"}, nativeACMEStartup{frontend: "site"}},
	} {
		fs := flag.NewFlagSet("owned", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfg := bindNativeACMEStartup(fs)
		if err := fs.Parse(tt.args); err != nil || *cfg != tt.want || fs.NArg() != 0 {
			t.Errorf("%v: got %+v, err %v", tt.args, *cfg, err)
		}
	}
}

func TestNativeACMEStartupWatchDiagnosticAndUsage(t *testing.T) {
	var out bytes.Buffer
	fs := flag.NewFlagSet("owned", flag.ContinueOnError)
	fs.SetOutput(&out)
	cfg := bindNativeACMEStartup(fs)
	if err := fs.Parse([]string{"--management-acme-watch=synthetic-invalid-watch"}); err == nil ||
		strings.Count(out.String(), "synthetic-invalid-watch") != 1 || cfg.watch {
		t.Fatalf("unexpected invalid watch result: %v; %q", err, out.String())
	}
	out.Reset()
	fs = flag.NewFlagSet("owned", flag.ContinueOnError)
	fs.SetOutput(&out)
	cfg = bindNativeACMEStartup(fs)
	if err := fs.Parse([]string{"--management-acme-watch", "--management-acme-watch=synthetic-ignored-watch"}); err != nil ||
		!cfg.duplicate || !cfg.watch || out.Len() != 0 {
		t.Fatalf("unexpected duplicate watch result: %v; %q", err, out.String())
	}
	fs.PrintDefaults()
	if !strings.Contains(out.String(), "-management-acme-recover string") {
		t.Fatalf("native ACME path type missing from help: %q", out.String())
	}
}
