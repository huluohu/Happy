//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeSMBProfileCheckOfflineAdmission(t *testing.T) {
	root := t.TempDir()
	data, shared, team, secrets := filepath.Join(root, "data"), filepath.Join(root, "share"), filepath.Join(root, "team"), filepath.Join(root, "custody")
	for _, dir := range []string{data, shared, team, secrets} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	port, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer port.Close() // Preflight must work even while the intended SMB port is occupied.
	const privateValue = "private-preflight-passphrase-345678901"
	file := filepath.Join(team, "review.bin")
	primary, reader, profile := filepath.Join(secrets, "owner"), filepath.Join(secrets, "reader"), filepath.Join(secrets, "profile")
	write := func(target string, body any) {
		raw, _ := json.Marshal(body)
		if err := os.WriteFile(target, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	credential := func(user string) map[string]string {
		return map[string]string{"username": user, "password": privateValue}
	}
	write(primary, credential("owner-reader"))
	write(reader, credential("team-reviewer"))
	write(file, "fixture file content")
	write(filepath.Join(shared, "public.bin"), "fixture file content")
	write(profile, map[string]any{"version": 1, "port": port.Addr().(*net.TCPAddr).Port, "directory": shared, "credentialFile": primary,
		"additionalShares": []any{map[string]any{"name": "team-files", "directory": team, "readerCredentialFiles": []string{reader}}}})
	smbPort := port.Addr().(*net.TCPAddr).Port
	managementPort := 16666
	if managementPort == smbPort {
		managementPort++
	}
	args := []string{"smb-profile-check", "--profile=" + profile, "--data=" + data, fmt.Sprintf("--management-listen=127.0.0.1:%d", managementPort)}
	for _, test := range []struct {
		name string
		edit func()
		ok   bool
	}{
		{"valid profile despite occupied port", func() {}, true},
		{"duplicate account across shares", func() { write(reader, credential("owner-reader")) }, false},
		{"unsafe file excluded from startup", func() {
			write(reader, credential("team-reviewer"))
			if err := os.Chmod(file, 0644); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"repaired profile", func() {
			if err := os.Chmod(file, 0600); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.edit()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, args...)
			}
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if (err == nil) != test.ok || test.ok && !bytes.Contains(out, []byte("smb_profile_snapshot_verified shares=2 accounts=2 listeners_not_checked")) ||
				!test.ok && (!bytes.HasSuffix(bytes.TrimSpace(out), []byte("smb_local_share_unavailable")) || bytes.Contains(out, []byte("smb_profile_snapshot_verified"))) {
				t.Fatalf("wrong preflight result: %v %q", err, out)
			}
			for _, hidden := range []string{root, privateValue, "team-files", "team-reviewer", "owner-reader", "fixture file content"} {
				if bytes.Contains(out, []byte(hidden)) {
					t.Fatal("preflight exposed private profile information")
				}
			}
			if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
				t.Fatal("preflight modified the data directory")
			}
		})
	}
	t.Run("explicit dedicated transport", func(t *testing.T) {
		const flag = "--require-dedicated-account-transports"
		const legacy = "smb_profile_snapshot_verified shares=1 accounts=2 listeners_not_checked"
		const dedicated = "smb_profile_snapshot_verified shares=1 accounts=2 dedicated_account_transports=true listeners_not_checked"
		var stdin []byte
		preflight := func(want string, success bool, argv ...string) {
			t.Helper()
			before, err := os.ReadFile(profile)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, argv...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, argv...)
			}
			cmd.Dir = root
			if stdin != nil {
				cmd.Stdin = bytes.NewReader(stdin)
			}
			out, err := cmd.CombinedOutput()
			if success {
				if err != nil || string(out) != want+"\n" {
					t.Fatal("unexpected dedicated preflight result")
				}
			} else if err == nil || !bytes.HasSuffix(bytes.TrimSpace(out), []byte(want)) || bytes.Contains(out, []byte("snapshot_verified")) {
				t.Fatal("wrong refusal", want)
			}
			for _, hidden := range []string{root, privateValue, "team-reviewer", "owner-reader", "retained-user", "not-listed"} {
				if bytes.Contains(out, []byte(hidden)) {
					t.Fatal("private preflight input disclosed")
				}
			}
			if after, err := os.ReadFile(profile); err != nil || !bytes.Equal(before, after) {
				t.Fatal("profile modified")
			}
			if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
				t.Fatal("application state modified")
			}
		}
		body := map[string]any{"version": 1, "port": smbPort, "directory": shared, "credentialFile": primary, "readerCredentialFiles": []string{reader}}
		write(profile, body)
		strict := append([]string{args[0], flag}, args[1:]...)
		preflight(legacy, true, args...)
		preflight("smb_native_profile_invalid", false, strict...)
		body["dedicatedAccountTransports"] = true
		write(profile, body)
		preflight(legacy, true, args...)
		preflight(dedicated, true, strict...)
		preflight(dedicated, true, append(args, flag)...)
		const count = "--expected-accounts="
		preflight(dedicated, true, append(strict, count+"2")...)
		preflight(dedicated, true, append([]string{args[0], count + "2", flag}, args[1:]...)...)
		for _, bad := range []string{"", "0", "4", "02", "2 ", "+2", "2\n", "2=2", "２"} {
			preflight("smb_profile_check_usage", false, append(strict, count+bad)...)
		}
		preflight("smb_profile_check_usage", false, append(args, count+"2")...)
		preflight("smb_profile_check_usage", false, append(strict, count+"2", count+"2")...)
		preflight("smb_profile_check_usage", false, args[0], flag, count+"2", count+"1", args[2], args[3])
		preflight("smb_native_profile_invalid", false, append(strict, count+"1")...)
		preflight("smb_native_profile_invalid", false, append(strict, count+"3")...)
		delete(body, "readerCredentialFiles")
		write(profile, body)
		preflight("smb_profile_snapshot_verified shares=1 accounts=1 dedicated_account_transports=true listeners_not_checked", true, append(strict, count+"1")...)
		preflight("smb_native_profile_invalid", false, append(strict, count+"2")...)
		// An account on another share cannot satisfy the requested default share.
		body["additionalShares"] = []any{map[string]any{"name": "team-files", "directory": team, "readerCredentialFiles": []string{reader}}}
		write(profile, body)
		preflight("smb_native_profile_invalid", false, append(strict, count+"2")...)
		delete(body, "additionalShares")
		body["privateLAN"] = map[string]string{"address": "192.168.1.10", "client": "192.168.1.11"}
		write(profile, body)
		preflight("smb_native_profile_invalid", false, append(strict, count+"1")...)
		delete(body, "privateLAN")
		body["readerCredentialFiles"] = []string{reader}
		write(profile, body)
		preflight("smb_profile_check_usage", false, append(strict, flag)...)
		preflight("smb_profile_check_usage", false, append(args, flag+"=false")...)
		preflight("smb_profile_check_usage", false, args[0], flag, args[2], args[3])
		body["version"] = 2
		body["suspendedAccounts"] = []string{"team-reviewer"}
		write(profile, body)
		preflight("smb_native_profile_invalid", false, append(strict, count+"1")...)
		preflight("smb_profile_snapshot_verified shares=1 accounts=1 suspended=1 dedicated_account_transports=true listeners_not_checked", true, strict...)
		preflight("smb_profile_snapshot_verified shares=1 accounts=1 suspended=1 listeners_not_checked", true, args...)
		const verify = "--require-suspended-account-stdin"
		check := append(append([]string{}, strict...), verify)
		const verified = "smb_profile_snapshot_verified shares=1 accounts=1 suspended=1 dedicated_account_transports=true suspended_account_verified=true listeners_not_checked"
		stdin = []byte("team-reviewer\n")
		preflight(verified, true, check...)
		preflight("smb_profile_check_usage", false, append(args, verify)...)
		preflight("smb_profile_check_usage", false, append(check, verify)...)
		preflight("smb_profile_check_usage", false, append(strict, verify+"=team-reviewer")...)
		for _, input := range []string{"", "team-reviewer", "team-reviewer\r\n", "team-reviewer\n\n", "team-reviewer\nowner-reader\n", " team-reviewer\n", "root\n", "TEAM-REVIEWER\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"} {
			stdin = []byte(input)
			preflight("smb_profile_check_usage", false, check...)
		}
		for _, name := range []string{"owner-reader", "not-listed"} {
			stdin = []byte(name + "\n")
			preflight("smb_native_profile_invalid", false, check...)
		}
		stdin = []byte("team-reviewer\n")
		body["suspendedAccounts"] = []string{"owner-reader"}
		write(profile, body)
		preflight("smb_native_profile_invalid", false, check...)
		body["version"] = 1
		delete(body, "suspendedAccounts")
		write(profile, body)
		preflight("smb_native_profile_invalid", false, check...)
		third := filepath.Join(secrets, "third")
		write(third, credential("retained-user"))
		body["readerCredentialFiles"] = []string{reader, third}
		write(profile, body)
		preflight("smb_profile_snapshot_verified shares=1 accounts=3 dedicated_account_transports=true listeners_not_checked", true, append(strict, count+"3")...)
		body["version"] = 2
		body["suspendedAccounts"] = []string{"retained-user", "team-reviewer"}
		write(profile, body)
		preflight("smb_profile_snapshot_verified shares=1 accounts=1 suspended=2 dedicated_account_transports=true suspended_account_verified=true listeners_not_checked", true, check...)
		delete(body, "dedicatedAccountTransports")
		write(profile, body)
		preflight("smb_native_profile_invalid", false, check...)
		preflight("smb_native_profile_invalid", false, strict...)
	})
}
