package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"happy.local/happy/packaging/native/linux-systemd/internal/native"
)

func cliHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

// This is a compile-only synthetic program, not a product or compatibility run.
func cliInventory(t *testing.T) (native.BinaryInventory, string) {
	t.Helper()
	dir := t.TempDir()
	program := filepath.Join(dir, "synthetic")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", program, "../../internal/native/testdata/main.go")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "GOARM64=v8.0", "CGO_ENABLED=0", "GOPROXY=off")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("compile-only fixture: %v\n%s", e, out)
	}
	raw, e := os.ReadFile(program)
	if e != nil {
		t.Fatal(e)
	}
	p := native.ProgramInventory{Path: program, SHA256: cliHash(raw), SourceCommit: strings.Repeat("1", 40), SourceTree: strings.Repeat("2", 40), GoVersion: runtime.Version(), OS: "linux", Arch: "amd64", ISA: "v1", VerificationSHA256: strings.Repeat("3", 64)}
	in := native.BinaryInventory{Format: "happy-native-inventory-v1", Product: p, Helper: p, PayloadFiles: []native.InventoryFile{}, CompatibilityFiles: []native.InventoryFile{}, SourceDateEpoch: 1234567890, Predecessors: []native.Manifest{}}
	for _, name := range []string{"happy.service.in", "README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md", "docs/password-policy.md", "licenses/test.txt", "core.cdx.json", "web.cdx.json"} {
		data := []byte("synthetic " + name)
		if name == "happy.service.in" {
			data, e = os.ReadFile(filepath.Join("..", "..", "internal", "native", "assets", name))
			if e != nil {
				t.Fatal(e)
			}
		}
		source := filepath.Join(dir, strings.ReplaceAll(name, "/", "-"))
		if e := os.WriteFile(source, data, 0600); e != nil {
			t.Fatal(e)
		}
		in.PayloadFiles = append(in.PayloadFiles, native.InventoryFile{Path: name, SourcePath: source, SHA256: cliHash(data), Size: int64(len(data)), Mode: 0644})
	}
	return in, dir
}
func TestBundleCommandBoundaryAndDeterminism(t *testing.T) {
	in, dir := cliInventory(t)
	raw, _ := json.Marshal(in)
	inv := filepath.Join(dir, "inventory.json")
	if e := os.WriteFile(inv, raw, 0600); e != nil {
		t.Fatal(e)
	}
	args := func(out string) []string {
		return []string{"bundle", "--inventory", inv, "--release-id", "candidate-test", "--release-sequence", "1", "--out", out}
	}
	var first []byte
	for i, name := range []string{"one.tar.gz", "two.tar.gz"} {
		out := filepath.Join(dir, name)
		var response bytes.Buffer
		if code := run(args(out), &response); code != 0 {
			t.Fatalf("bundle CLI unavailable: code%d %s", code, response.String())
		}
		data, e := os.ReadFile(out)
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.Open(out)
		if e != nil {
			t.Fatal(e)
		}
		verified, e := native.VerifyBundle(f, cliHash(data))
		f.Close()
		if e != nil || len(verified.Manifest.UpgradeFrom) != 0 {
			t.Fatal("strict verification/empty first-release relation", e)
		}
		var result map[string]any
		if e := json.Unmarshal(response.Bytes(), &result); e != nil {
			t.Fatal(e)
		}
		if result["archiveSHA256"] != cliHash(data) || result["manifestSHA256"] != verified.ManifestSHA256 {
			t.Fatal("output hashes not bound", result)
		}
		if i == 0 {
			first = data
		} else if !bytes.Equal(first, data) {
			t.Fatal("same-input builds differ")
		}
	}
	t.Run("existing-output", func(t *testing.T) {
		out := filepath.Join(dir, "existing")
		original := []byte("must stay")
		os.WriteFile(out, original, 0600)
		var response bytes.Buffer
		if code := run(args(out), &response); code == 0 {
			t.Fatal("overwrote existing output")
		}
		after, e := os.ReadFile(out)
		if e != nil || !bytes.Equal(after, original) {
			t.Fatal("existing output changed", e)
		}
	})
	t.Run("inventory-symlink", func(t *testing.T) {
		link := filepath.Join(dir, "inventory-link")
		if e := os.Symlink(inv, link); e != nil {
			t.Fatal(e)
		}
		out := filepath.Join(dir, "symlink-input.tar.gz")
		command := args(out)
		command[2] = link
		var response bytes.Buffer
		if code := run(command, &response); code != 2 {
			t.Fatalf("nonregular inventory accepted: %d %s", code, response.String())
		}
		if _, e := os.Lstat(out); !os.IsNotExist(e) {
			t.Fatal("nonregular inventory published output", e)
		}
	})
	t.Run("output-symlink", func(t *testing.T) {
		out := filepath.Join(dir, "output-link")
		target := filepath.Join(dir, "must-not-create")
		if e := os.Symlink(target, out); e != nil {
			t.Fatal(e)
		}
		var response bytes.Buffer
		if code := run(args(out), &response); code == 0 {
			t.Fatal("existing symlink output accepted")
		}
		if _, e := os.Stat(target); !os.IsNotExist(e) {
			t.Fatal("symlink target created", e)
		}
	})
	cases := map[string][]byte{
		"duplicate":    append([]byte(`{"format":"happy-native-inventory-v1",`), raw[1:]...),
		"unknown":      append([]byte(`{"unexpected":true,`), raw[1:]...),
		"alias":        bytes.Replace(raw, []byte(`"format"`), []byte(`"Format"`), 1),
		"null":         bytes.Replace(raw, []byte(`"predecessors":[]`), []byte(`"predecessors":null`), 1),
		"missing":      bytes.Replace(raw, []byte(`"cgoEnabled":false,`), nil, 1),
		"too-large":    bytes.Repeat([]byte(" "), (16<<20)+1),
		"wrong-source": bytes.Replace(raw, []byte(`"sourceTree":"`+strings.Repeat("2", 40)), []byte(`"sourceTree":"`+strings.Repeat("4", 40)), 1),
		"wrong-binary": bytes.Replace(raw, []byte(in.Product.SHA256), []byte(strings.Repeat("f", 64)), 1),
	}
	for name, invalid := range cases {
		t.Run(name, func(t *testing.T) {
			os.WriteFile(inv, invalid, 0600)
			out := filepath.Join(dir, name+".tar.gz")
			var response bytes.Buffer
			if code := run(args(out), &response); code != 2 {
				t.Fatalf("invalid input exit %d: %s", code, response.String())
			}
			if _, e := os.Lstat(out); !os.IsNotExist(e) {
				t.Fatal("invalid input published output", e)
			}
		})
	}
}
