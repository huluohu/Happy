package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestACMEManagementRebuildNativeInputBoundaries(t *testing.T) {
	_, _, v, i, _ := acmeManagementFixture(t)
	for _, kind := range []string{"version", "owner", "epoch", "leaf", "trust", "directory", "address", "duplicate", "null", "mode"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(i.data.input)
			var cfg acmeInstallationInput
			if e := json.Unmarshal(raw, &cfg); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "version":
				cfg.Version = 2
			case "owner":
				cfg.Binding.Owner = strings.Repeat("1", 64)
			case "epoch":
				cfg.Binding.Epoch++
			case "leaf":
				cfg.Leaves[0].SPKI = strings.Repeat("1", 64)
			case "trust":
				cfg.TransportCertificates = [][]byte{[]byte("not CA")}
			case "directory":
				cfg.DirectoryURL = "https://public.example:18443/directory"
			case "address":
				cfg.Address = "192.0.2.1:18443"
			}
			raw, _ = json.Marshal(cfg)
			if kind == "duplicate" {
				raw = bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
			}
			if kind == "null" {
				raw = bytes.Replace(raw, []byte(`"termsURL":"https://issuer.test:18443/terms"`), []byte(`"termsURL":null`), 1)
			}
			path := filepath.Join(localPrivateDir(t), "input.json")
			mode := os.FileMode(0600)
			if kind == "mode" {
				mode = 0644
			}
			if e := os.WriteFile(path, raw, mode); e != nil {
				t.Fatal(e)
			}
			cap, e := OpenACMEInstallation(path, v)
			if e == nil || cap != nil {
				t.Fatal("unsafe native input accepted", kind)
			}
		})
	}
}
func TestACMEManagementRebuildSourceAuthorityPolicy(t *testing.T) {
	g, _, _, _, _ := acmeManagementFixture(t)
	for _, host := range []string{"example.test", "EXAMPLE.test:18080", "example.test.:18080", "example.test:18081", "*.example.test:18080", "127.0.0.1:18080", "user@example.test:18080"} {
		s := g.state.Services[len(g.state.Services)-1]
		s.HTTPHost = host
		if _, ok := acmeSourceDNS(s); ok {
			t.Fatalf("invalid full authority accepted: %s", host)
		}
	}
}
func TestACMEManagementRebuildPreviewCapacityAndCloseOwnership(t *testing.T) {
	g, p, v, i, d := acmeManagementFixture(t)
	if e := g.InstallACME(p, i); e != nil {
		t.Fatal(e)
	}
	for n := 0; n < 32; n++ {
		if _, e := g.PreviewACME(context.Background(), p, d); e != nil {
			t.Fatal(n, e)
		}
	}
	if _, e := g.PreviewACME(context.Background(), p, d); e == nil || e.Error() != "capacity" {
		t.Fatal("unbounded preview", e)
	}
	g.Close()
	if i.live() {
		t.Fatal("gateway close left installation live")
	}
	v.life.Lock()
	closed := v.closed
	v.life.Unlock()
	if closed {
		t.Fatal("gateway closed borrowed vault")
	}
	if _, e := g.ACMEStatus(p); e == nil {
		t.Fatal("closed gateway status succeeded")
	}
}
