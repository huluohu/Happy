//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"github.com/go-filesystems/smb"
	"happy.local/happy/internal/core"
	"os"
	"path/filepath"
	"testing"
)

// Each pass reopens the original private profile and every credential. No
// socket, SMB session, live management account or external data is needed.
func TestNativeSMBSuspendedProfileReopensBeforeServing(t *testing.T) {
	base := t.TempDir()
	data, source, custody := filepath.Join(base, "data"), filepath.Join(base, "shared"), filepath.Join(base, "private")
	for _, dir := range []string{data, source, custody} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile := filepath.Join(custody, "profile")
	primary, reader := filepath.Join(custody, "first"), filepath.Join(custody, "second")
	for path, name := range map[string]string{primary: "main-reader", reader: "backup-reader"} {
		put(path, map[string]string{"username": name, "password": "synthetic-private-credential-0123456789"})
	}
	put(filepath.Join(source, "example.bin"), "owned snapshot")
	body := map[string]any{"version": 2, "directory": source, "credentialFile": primary, "readerCredentialFiles": []string{reader}, "port": 14445, "suspendedAccounts": []string{"main-reader"}}
	put(profile, body)
	check := func(suspended bool) {
		t.Helper()
		p, err := core.LoadNativeSMBProfile(profile, data, "16666")
		if err != nil {
			t.Fatal(err)
		}
		ready, err := prepareManagedNativeSMB(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(ready.watch.key[:])
		defer ready.workspace.close()
		server := smb.New()
		defer server.Close()
		register := smbProfileRegistration(server, &ready.admission)
		register(ready.user, ready.password)
		for _, entry := range ready.defaultReaders {
			register(entry.user, entry.password)
		}
		if len(ready.watch.files) != 2 || !ready.watch.current(t.Context()) {
			t.Fatal("wrong credential set")
		}
		if _, err := server.FreezeLocalAccountData("main-reader"); suspended && err != smb.ErrLocalRetirementNotRegistered || !suspended && err != nil {
			t.Fatalf("wrong primary registration: %v", err)
		}
		if _, err := server.FreezeLocalAccountData("backup-reader"); err != nil {
			t.Fatalf("sibling not registered: %v", err)
		}
		var out bytes.Buffer
		if err := runSMBProfileCheck(t.Context(), []string{"--profile=" + profile, "--data=" + data, "--management-listen=127.0.0.1:16666"}, &out); err != nil {
			t.Fatal(err)
		}
		want := "smb_profile_snapshot_verified shares=1 accounts=2 listeners_not_checked\n"
		if suspended {
			want = "smb_profile_snapshot_verified shares=1 accounts=1 suspended=1 listeners_not_checked\n"
		}
		if out.String() != want {
			t.Fatal("unexpected preflight output")
		}
	}
	check(true)
	check(true)
	for _, names := range []any{nil, []string{}, []string{"main-reader", "main-reader"}, []string{"unknown"}, []string{"main-reader", "backup-reader"}} {
		body["suspendedAccounts"] = names
		put(profile, body)
		var output bytes.Buffer
		if err := runSMBProfileCheck(t.Context(), []string{"--profile=" + profile, "--data=" + data, "--management-listen=127.0.0.1:16666"}, &output); err == nil || output.Len() != 0 {
			t.Fatal("invalid suspension admitted")
		}
	}
	body["version"] = 1
	body["suspendedAccounts"] = []string{"main-reader"}
	put(profile, body)
	if _, err := core.LoadNativeSMBProfile(profile, data, "16666"); err == nil {
		t.Fatal("v1 silently accepted suspension")
	}
	delete(body, "suspendedAccounts")
	put(profile, body)
	check(false)
}
