//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"happy.local/happy/internal/frpingress"
)

func TestNamedChooserAtomicPublication(t *testing.T) {
	for _, name := range []string{"success", "stop-before-publication", "final-name-race", "lost-durability"} {
		t.Run(name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			if err := root.WriteFile(frpNamedProfiles[0], []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var injected = errors.New("fixture")
			before := func() error {
				switch name {
				case "stop-before-publication":
					cancel()
				case "final-name-race":
					return root.WriteFile(frpNamedManifest, []byte("winner"), 0600)
				}
				return nil
			}
			sync := func() error {
				if name == "lost-durability" {
					return injected
				}
				return dir.Sync()
			}
			got := publishNamedManifest(ctx, root, dir, []byte("checked"), before, sync)
			body, read := root.ReadFile(frpNamedManifest)
			switch name {
			case "success":
				if got != nil || read != nil || string(body) != "checked" {
					t.Fatalf("publish: %v %q %v", got, body, read)
				}
			case "stop-before-publication":
				if got == nil || !os.IsNotExist(read) {
					t.Fatalf("abort: %v %v", got, read)
				}
			case "final-name-race":
				if got == nil || read != nil || string(body) != "winner" {
					t.Fatalf("clobber: %v %q %v", got, body, read)
				}
			case "lost-durability":
				if !errors.Is(got, errNamedChooserUnconfirmed) || read != nil || string(body) != "checked" {
					t.Fatalf("uncertain: %v %q %v", got, body, read)
				}
			}
			keep, err := root.ReadFile(frpNamedProfiles[0])
			if err != nil || string(keep) != "original" {
				t.Fatal("profile modified")
			}
			entries, err := dir.ReadDir(-1)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.Name() != frpNamedManifest && e.Name() != frpNamedProfiles[0] {
					t.Fatalf("unexpected output %s", e.Name())
				}
			}
		})
	}
}

func TestNamedChooserRoundTripWithoutInitialize(t *testing.T) {
	// Match the native install's service-owned directory mode; TempDir's
	// numbered child uses 0777 before umask, not its private parent's 0700.
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	dir, err := namedOfflineDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if peer, err := namedOfflineDirectory(root); err == nil {
		peer.Close()
		t.Fatal("concurrent offline lock admitted")
	}
	if !namedManifestAbsent(root) {
		t.Fatal("fresh pair unavailable")
	}
	var seed namedFRPManifest
	seed.Version, seed.Generation, seed.ListenPort = 1, strings.Repeat("f", 64), 17450
	for i, host := range []string{"a.frp.test", "b.frp.test"} {
		profile := namedManagedFixtureProfile(t, host, 17451+i, []string{"a", "c"}[i], []string{"b", "d"}[i])
		raw, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(frpNamedProfiles[i], raw, 0600); err != nil {
			t.Fatal(err)
		}
		seed.Services[i].Host = host
		seed.Services[i].ID = strings.Repeat([]string{"1", "2"}[i], 64)
	}
	digest := strings.Repeat("a", 64)
	build := func(s namedFRPManifest) ([]byte, error) {
		return chooseNamedManifest(t.Context(), root, s, 16666, "/unused/frps", digest)
	}
	invalid := seed
	invalid.Services[0].Host = "wrong.frp.test"
	if _, err := build(invalid); err == nil {
		t.Fatal("accepted wrong leaf DNS SAN")
	}
	invalid = seed
	invalid.ListenPort = 17451
	if _, err := build(invalid); err == nil {
		t.Fatal("accepted listener/worker port collision")
	}
	raw, err := build(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishNamedManifest(t.Context(), root, dir, raw, func() error { return nil }, dir.Sync); err != nil {
		t.Fatal(err)
	}
	cfg, err := readNamedFRPManifest(root, 16666)
	if err != nil || cfg == nil || cfg.Listener.Port() != 17450 || cfg.Binding.Services[0].Route.Backend.Port() != 17451 || cfg.Binding.Services[1].Route.Backend.Port() != 17452 {
		t.Fatalf("strict parser: %v", err)
	}
	if !frpingress.NamedRetirementUninitialized(root) || namedManifestAbsent(root) {
		t.Fatal("manifest write initialized or exposed replacement")
	}
	if err := frpingress.Initialize(root, cfg.Binding); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove(frpNamedManifest); err != nil {
		t.Fatal(err)
	}
	if namedManifestAbsent(root) {
		t.Fatal("retirement custody accepted a replacement manifest")
	}
	if err := root.Symlink("missing", frpNamedManifest); err != nil {
		t.Fatal(err)
	}
	if namedManifestAbsent(root) {
		t.Fatal("dangling symlink accepted")
	}
}
