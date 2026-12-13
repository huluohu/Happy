//go:build linux

package main

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"os"
	"path/filepath"
	"testing"
)

// The actual final preparation gate, with no listener or management login.
func TestNativeSMBStartupRequiresOriginalApproval(t *testing.T) {
	for _, tc := range []string{"v1", "v2", "suspended", "changed-list", "cleared", "same-json-new-inode", "same-inode-new-parent", "permissions", "changed-port", "altered-copy", "removed", "same-data-reserialized"} {
		t.Run(tc, func(t *testing.T) {
			base := t.TempDir()
			data, source, custody := filepath.Join(base, "data"), filepath.Join(base, "shared"), filepath.Join(base, "policy")
			for _, dir := range []string{data, source, custody} {
				if e := os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
			}
			profile := filepath.Join(custody, "approved.json")
			put := func(path string, v []byte) {
				t.Helper()
				if e := os.WriteFile(path, v, 0600); e != nil {
					t.Fatal(e)
				}
			}
			encode := func(v any) []byte {
				t.Helper()
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			primary, reader := filepath.Join(custody, "first"), filepath.Join(custody, "second")
			for path, user := range map[string]string{primary: "main-reader", reader: "backup-reader"} {
				put(path, encode(map[string]string{"username": user, "password": "synthetic-private-credential-0123456789"}))
			}
			put(filepath.Join(source, "input.bin"), []byte("owned"))
			before := core.NativeSMBProfile{Version: 2, Directory: source, CredentialFile: primary, Port: 14445, ReaderCredentialFiles: []string{reader}, SuspendedAccounts: []string{"main-reader"}}
			if tc == "v1" || tc == "suspended" {
				before.Version, before.SuspendedAccounts = 1, nil
			}
			put(profile, encode(before))
			p, binding, e := core.OpenNativeSMBStartup(profile, data, "16666")
			if e != nil {
				t.Fatal(e)
			}
			defer binding.Close()
			var checked *preparedNativeSMB
			if tc != "v1" && tc != "v2" {
				if !binding.Current(p) {
					t.Fatal("initial approval refused")
				}
				checked, e = prepareManagedNativeSMB(t.Context(), p)
				if e != nil {
					t.Fatal(e)
				}
			}
			rename := func(old, new string) {
				t.Helper()
				if e := os.Rename(old, new); e != nil {
					t.Fatal(e)
				}
			}
			switch tc {
			case "suspended":
				before.Version, before.SuspendedAccounts = 2, []string{"main-reader"}
				put(profile, encode(before))
			case "changed-list":
				before.SuspendedAccounts = []string{"backup-reader"}
				put(profile, encode(before))
			case "cleared":
				before.Version, before.SuspendedAccounts = 1, nil
				put(profile, encode(before))
			case "same-json-new-inode":
				put(profile+".next", encode(before))
				rename(profile+".next", profile)
			case "same-inode-new-parent":
				rename(custody, custody+".old")
				if e := os.Mkdir(custody, 0700); e != nil {
					t.Fatal(e)
				}
				for _, path := range []string{profile, primary, reader} {
					rename(filepath.Join(custody+".old", filepath.Base(path)), path)
				}
			case "permissions":
				if e := os.Chmod(profile, 0644); e != nil {
					t.Fatal(e)
				}
			case "changed-port":
				before.Port++
				put(profile, encode(before))
			case "altered-copy":
				p.SuspendedAccounts[0] = "backup-reader"
			case "removed":
				if e := os.Remove(profile); e != nil {
					t.Fatal(e)
				}
			case "same-data-reserialized":
				put(profile, append(encode(before), '\n'))
			}
			if checked != nil {
				if ready, e := finishApprovedNativeSMB(t.Context(), p, binding, checked); e == nil || ready != nil {
					t.Fatal("stale startup admitted")
				}
				if ready, e := prepareApprovedNativeSMB(t.Context(), p, binding); e == nil || ready != nil {
					t.Fatal("stale re-open admitted")
				}
				return
			}
			ready, e := prepareApprovedNativeSMB(t.Context(), p, binding)
			if e != nil {
				t.Fatal(e)
			}
			defer ready.workspace.close()
			defer clear(ready.watch.key[:])
			if tc == "v1" && ready.accountCount != 2 || tc == "v2" && ready.accountCount != 1 {
				t.Fatal("wrong roster")
			}
			if again, e := prepareApprovedNativeSMB(t.Context(), p, binding); again != nil || e == nil {
				t.Fatal("reused admission")
			}
		})
	}
}
