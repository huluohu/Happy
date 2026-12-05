package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIPDBVerifyOwnedOfficialFixtures(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("private input loader supports Linux and macOS")
	}
	for _, fixture := range []struct {
		short        string
		family, size int
		sha          string
	}{
		{"v4", 4, 1442126, "b8b47ff34eb1275d1cd12d53f2dad4d00c06fc1371292604b42300dfe917efc0"},
		{"v6", 6, 3015038, "4d4d9e3e9aa6e51b2dcb043faad2df58a4b3701b1f25c6b45b31e5988d806bc9"},
	} {
		t.Run(fixture.short, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("../../internal/core/testdata/ipdb", fixture.short+".xdb"))
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "owned-input.xdb")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err = runIPDBVerify([]string{"--file", path, "--sha256", fixture.sha}, &out); err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("{\"format\":\"ip2region-xdb\",\"family\":%d,\"bytes\":%d}\n", fixture.family, fixture.size)
			if out.String() != want {
				t.Fatal("unexpected structural verification output")
			}
			after, err := os.Stat(path)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("input file changed")
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatal("input bytes changed")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatal("read-only verifier created artifacts")
			}
		})
	}
}

func TestIPDBVerifyPinnedDigestPrecedenceAndPrivateBounds(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("private input loader supports Linux and macOS")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "owned-input.xdb")
	raw, err := os.ReadFile("../../internal/core/testdata/ipdb/v4.xdb")
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(raw[:2], 7) // deliberately unsupported XDB version
	check := func(file, sha, code string, extra ...string) {
		t.Helper()
		var out bytes.Buffer
		got := runIPDBVerify(append([]string{"--file", file, "--sha256", sha}, extra...), &out)
		if got == nil || got.Error() != code || out.Len() != 0 {
			t.Fatalf("expected only redacted %s", code)
		}
	}
	for _, file := range [][]byte{raw, raw[:64]} {
		if err = os.WriteFile(path, file, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(file)
		check(path, strings.Repeat("0", 64), "ipdb_verify_checksum_mismatch")
		check(path, hex.EncodeToString(sum[:]), "ipdb_verify_incompatible")
		check(path, strings.ToUpper(hex.EncodeToString(sum[:])), "ipdb_verify_usage")
		check(path, hex.EncodeToString(sum[:]), "ipdb_verify_usage", "--data", "unused")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	check(path, strings.Repeat("0", 64), "ipdb_verify_unavailable")
	alias := filepath.Join(dir, "alias.xdb")
	if err = os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	check(alias, strings.Repeat("0", 64), "ipdb_verify_unavailable")
}
