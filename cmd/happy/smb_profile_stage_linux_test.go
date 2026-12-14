//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

func TestSMBStageDedicatedSuspension(t *testing.T) {
	root := t.TempDir()
	data, shared, private := filepath.Join(root, "data"), filepath.Join(root, "share"), filepath.Join(root, "private")
	for _, path := range []string{data, shared, private} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("write fixture")
		}
		return raw
	}
	const password = "synthetic-private-credential-0123456789"
	paths := []string{}
	for i, name := range []string{"main-reader", "old-reader", "new-reader"} {
		path := filepath.Join(private, fmt.Sprintf("cred%d", i))
		write(path, map[string]string{"username": name, "password": password})
		paths = append(paths, path)
	}
	write(filepath.Join(shared, "public.bin"), "owned snapshot")
	p := core.NativeSMBProfile{Version: 2, DedicatedAccountTransports: true, Directory: shared, CredentialFile: paths[0], ReaderCredentialFiles: paths[1:], Port: 14445, SuspendedAccounts: []string{"old-reader"}}
	source := filepath.Join(private, "original.json")
	raw := write(source, p)
	digest := func(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
	initial := digest(raw)
	read := func(path string) []byte {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	same := func(path string, want []byte) {
		if !bytes.Equal(read(path), want) {
			t.Fatal("changed input")
		}
	}
	invoke := func(want, target string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		cmd.Stdin = strings.NewReader(target + "\n")
		cmd.Dir = root
		out, e := cmd.CombinedOutput()
		if want == "" {
			if e == nil || !strings.HasPrefix(string(out), "smb_") || bytes.Contains(out, []byte("candidate_staged")) {
				t.Fatal("missing refusal")
			}
		} else if e != nil || string(out) != want+"\n" {
			t.Fatalf("unexpected result: %v", e)
		}
		for _, secret := range []string{password, "old-reader", "new-reader", "main-reader", root, initial} {
			if bytes.Contains(out, []byte(secret)) {
				t.Fatal("private output")
			}
		}
	}
	args := func(in, name, pin string) []string {
		return []string{smbStageCommand, "--profile=" + in, "--candidate=" + name, "--reviewed-profile-sha256=" + pin, "--data=" + data, "--management-listen=127.0.0.1:16666", "--confirm-offline-candidate"}
	}
	const dest = "next.candidate.json"
	path := filepath.Join(private, dest)
	regular := args(source, dest, initial)
	for _, bad := range [][]string{args(source, "../escape.candidate.json", initial), args(source, "original.json", initial), args(source, dest, strings.Repeat("a", 64)), regular[:6], append(regular, "--confirm-offline-candidate")} {
		invoke("", "new-reader", bad...)
	}
	for _, bad := range []string{"old-reader", "missing", "New-reader", "new-reader\nmain-reader"} {
		invoke("", bad, regular...)
	}
	sharedOnly := p
	sharedOnly.DedicatedAccountTransports = false
	other := filepath.Join(private, "other.json")
	invoke("", "new-reader", args(other, dest, digest(write(other, sharedOnly)))...)
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("refusal published")
	}
	configure := func(input, name, pin string) []string {
		flags := args(input, name, pin)
		flags[0] = smbStageDedicatedCommand
		return flags
	}
	readOnly := read(other)
	const configured = "smb_dedicated_candidate_staged review_required not_applied"
	dedicatedDest := filepath.Join(private, "dedicated.candidate.json")
	for _, denied := range [][]string{
		configure(other, "dedicated.candidate.json", initial),
		configure(source, "dedicated.candidate.json", initial),
		configure(other, "original.json", digest(readOnly)),
	} {
		invoke("", "", denied...)
	}
	if _, e := os.Lstat(dedicatedDest); !os.IsNotExist(e) {
		t.Fatal("invalid conversion wrote a profile")
	}
	invoke(configured, "", configure(other, "dedicated.candidate.json", digest(readOnly))...)
	kept := read(dedicatedDest)
	dedicated, dedicatedStart, e := core.OpenNativeSMBStartup(dedicatedDest, data, "16666")
	if e != nil {
		t.Fatal(e)
	}
	defer dedicatedStart.Close()
	if !reflect.DeepEqual(dedicated, p) || dedicatedStart.MatchesProfileSHA256(digest(readOnly)) ||
		!dedicatedStart.MatchesProfileSHA256(digest(kept)) {
		t.Fatal("transport conversion did not preserve the other approved settings")
	}
	invoke("", "", configure(other, "dedicated.candidate.json", digest(readOnly))...)
	same(other, readOnly)
	same(dedicatedDest, kept)
	v1Shared := sharedOnly
	v1Shared.Version, v1Shared.SuspendedAccounts = 1, nil
	v1SharedRaw := write(other, v1Shared)
	invoke(configured, "", configure(other, "dedicated-v1.candidate.json", digest(v1SharedRaw))...)
	copyV1, e := core.LoadNativeSMBProfile(filepath.Join(private, "dedicated-v1.candidate.json"), data, "16666")
	v1Shared.DedicatedAccountTransports = true
	if e != nil || !reflect.DeepEqual(copyV1, v1Shared) {
		t.Fatal("v1 profile was unexpectedly migrated or otherwise changed", e)
	}
	same(other, v1SharedRaw)
	if e := os.Symlink(source, path); e != nil {
		t.Fatal(e)
	}
	invoke("", "new-reader", regular...)
	if link, e := os.Readlink(path); e != nil || link != source {
		t.Fatal("changed symbolic destination")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	const staged = "smb_suspension_candidate_staged review_required not_applied"
	invoke(staged, "new-reader", regular...)
	got := read(path)
	info, e := os.Lstat(path)
	if e != nil || info.Mode() != 0600 || bytes.Contains(got, []byte(password)) {
		t.Fatal("invalid candidate")
	}
	next, s, e := core.OpenNativeSMBStartup(path, data, "16666")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	want := p
	want.SuspendedAccounts = []string{"old-reader", "new-reader"}
	if !reflect.DeepEqual(next, want) || s.MatchesProfileSHA256(initial) || !s.MatchesProfileSHA256(digest(got)) {
		t.Fatal("plan or pin mismatch")
	}
	invoke("", "main-reader", regular...)
	same(path, got)
	invoke("", "main-reader", args(path, "all.candidate.json", digest(got))...)
	invoke("", "new-reader", args(source, "wrong.candidate.json", digest(got))...)
	invoke("", "main-reader", args(path, "stale.candidate.json", initial)...)
	for _, name := range []string{"all", "wrong", "stale"} {
		if _, e := os.Lstat(filepath.Join(private, name+".candidate.json")); !os.IsNotExist(e) {
			t.Fatal("unexpected candidate")
		}
	}
	for _, account := range want.SuspendedAccounts {
		invoke("smb_profile_snapshot_verified shares=1 accounts=1 suspended=2 dedicated_account_transports=true suspended_account_verified=true listeners_not_checked", account, smbProfileCheckCommand, "--profile="+path, "--data="+data, "--management-listen=127.0.0.1:16666", "--require-dedicated-account-transports", "--require-suspended-account-stdin")
	}
	v1 := p
	v1.Version = 1
	v1.SuspendedAccounts = nil
	v1pin := digest(write(other, v1))
	invoke(staged, "main-reader", args(other, "first.candidate.json", v1pin)...)
	if entries, e := os.ReadDir(data); e != nil || len(entries) != 0 {
		t.Fatal("app state touched")
	}
	same(source, raw)
	same(path, got)

	// Interrupt after the anonymous write, before visibility. A change after
	// publication is uncertain, never permission to remove the linked object.
	for _, scene := range []string{"cancel", "replacement", "occupied", "after"} {
		t.Run(scene, func(t *testing.T) {
			a, held, e := core.OpenNativeSMBStartup(source, data, "16666")
			if e != nil {
				t.Fatal(e)
			}
			defer held.Close()
			ready, e := prepareManagedNativeSMB(t.Context(), a)
			if e != nil {
				t.Fatal(e)
			}
			defer ready.workspace.close()
			defer clear(ready.watch.key[:])
			name := scene + ".candidate.json"
			to := filepath.Join(private, name)
			calls := 0
			e = held.StageSuspension(a, initial, name, "new-reader", ready.admission, func() bool {
				calls++
				if calls == 2 {
					switch scene {
					case "cancel":
						return false
					case "replacement":
						if e := os.Rename(source, source+".old"); e != nil {
							t.Fatal(e)
						}
						write(source, p)
					case "occupied":
						write(to, "independent")
					}
				}
				return !(scene == "after" && calls == 3) && ready.watch.current(t.Context())
			})
			if e == nil || calls < 2 {
				t.Fatal("unexpected stage result")
			}
			switch scene {
			case "occupied":
				same(to, []byte("\"independent\""))
			case "after":
				if e.Error() != "smb_stage_unconfirmed" {
					t.Fatal("published file not classified as uncertain")
				}
				same(to, got)
			default:
				if _, e := os.Lstat(to); !os.IsNotExist(e) {
					t.Fatal("published partial candidate")
				}
			}
			same(source, raw)
		})
	}
}

func TestSMBDedicatedPairReadback(t *testing.T) {
	root := t.TempDir()
	data, shared, private := filepath.Join(root, "data"), filepath.Join(root, "share"), filepath.Join(root, "private")
	for _, path := range []string{data, shared, private} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("fixture")
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	cred, second := filepath.Join(private, "primary"), filepath.Join(private, "alternate")
	for path, name := range map[string]string{cred: "main-reader", second: "old-reader"} {
		write(path, map[string]string{"username": name, "password": "synthetic-private-credential-0123456789"})
	}
	write(filepath.Join(shared, "owned.bin"), "test")
	old := core.NativeSMBProfile{Version: 2, Directory: shared, CredentialFile: cred, ReaderCredentialFiles: []string{second}, Port: 14445, SuspendedAccounts: []string{"old-reader"}}
	original, copyPath := filepath.Join(private, "original.json"), filepath.Join(private, "after.candidate.json")
	before := write(original, old)
	next := old
	next.DedicatedAccountTransports = true
	after := write(copyPath, next)
	args := []string{"--profile=" + copyPath, "--data=" + data, "--management-listen=127.0.0.1:16666", "--require-dedicated-account-transports", "--original-profile=" + original, "--original-sha256=" + before, "--candidate-sha256=" + after}
	check := func(ok bool, a []string) {
		t.Helper()
		var out bytes.Buffer
		err := runSMBProfileCheck(t.Context(), a, &out)
		if ok {
			if err != nil || out.String() != "smb_dedicated_pair_matches approval_not_checked listeners_not_checked\n" {
				t.Fatal("expected readback only", err)
			}
		} else if err == nil || out.Len() != 0 {
			t.Fatal("accepted wrong pair")
		}
	}
	check(true, args)
	for i := 3; i < len(args); i++ {
		check(false, append(append([]string{}, args[:i]...), args[i+1:]...))
		check(false, append(append([]string{}, args...), args[i]))
	}
	for i, replacement := range map[int]string{0: "--profile=" + original, 4: "--original-profile=" + private + "/./original.json", 5: "--original-sha256=" + after, 6: "--candidate-sha256="} {
		changed := append([]string{}, args...)
		changed[i] = replacement
		check(false, changed)
	}
	for _, modify := range []func(*core.NativeSMBProfile){
		func(v *core.NativeSMBProfile) { v.Port++ },
		func(v *core.NativeSMBProfile) { v.SuspendedAccounts = []string{"main-reader"} },
		func(v *core.NativeSMBProfile) { v.CredentialFile, v.ReaderCredentialFiles = second, []string{cred} },
		func(v *core.NativeSMBProfile) { v.Version = 1; v.SuspendedAccounts = nil },
	} {
		different := next
		modify(&different)
		args[6] = "--candidate-sha256=" + write(copyPath, different)
		check(false, args)
	}
	old.Version = 1
	old.SuspendedAccounts = nil
	next = old
	next.DedicatedAccountTransports = true
	args[5] = "--original-sha256=" + write(original, old)
	args[6] = "--candidate-sha256=" + write(copyPath, next)
	check(true, args)
	for _, path := range []string{original, copyPath} {
		a, held, err := core.OpenNativeSMBStartup(original, data, "16666")
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		b, other, err := core.OpenNativeSMBStartup(copyPath, data, "16666")
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		matches := func() bool {
			return held.DedicatedCandidateMatches(a, strings.TrimPrefix(args[5], "--original-sha256="), other, b, strings.TrimPrefix(args[6], "--candidate-sha256="))
		}
		if !matches() {
			t.Fatal("unmodified pair")
		}
		raw, err := os.ReadFile(path)
		if err != nil || os.Rename(path, path+".previous") != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("fixture replacement")
		}
		if matches() {
			t.Fatal("accepted equal-byte replacement during comparison")
		}
	}
	if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
		t.Fatal("app state touched")
	}
}
