//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const stockPolicy = `{"version":1,"source":"Owned synthetic policy","license":"CC0 fixture","entries":["synthetic denylisted value"]}`

func TestOpenWrtFirstPolicyCommandBeforeOwnerEnrollment(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires dedicated test user; never exercise writes as root")
	}
	for _, mode := range []string{"empty", "prepared-tls", "unsafe-tls", "wrong-root", "wrong-group", "wrong-hash", "malformed", "source-alias", "retained-state", "retained-owner", "pending", "existing-policy", "dangling-policy", "locked", "startup-shared", "no-confirm"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			private, data := filepath.Join(root, "private"), filepath.Join(root, "state")
			for _, dir := range []string{private, data} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			tlsInputs := map[string][]byte{}
			if mode == "prepared-tls" || mode == "unsafe-tls" {
				input, ca, _ := nativeManagementTLSFixture(t, data, true)
				caPath := filepath.Join(data, "management-ca.pem")
				if err := os.Rename(ca, caPath); err != nil {
					t.Fatal(err)
				}
				if mode == "unsafe-tls" {
					if err := os.Chmod(input, 0644); err != nil {
						t.Fatal(err)
					}
				}
				for _, path := range []string{input, caPath} {
					content, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					tlsInputs[path] = content
				}
			}
			const policyName = "password-policy.json"
			src, dest := filepath.Join(private, policyName), filepath.Join(data, policyName)
			raw := []byte(stockPolicy)
			if mode == "malformed" {
				raw = []byte("not a policy")
			}
			if err := os.WriteFile(src, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "source-alias" {
				p := filepath.Join(private, "alias")
				if err := os.Rename(src, p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p, src); err != nil {
					t.Fatal(err)
				}
			}
			old := ""
			switch mode {
			case "retained-state":
				old = "state.json"
			case "retained-owner":
				old = "state.json.identity-required"
			case "pending":
				old = "state.json.identity-pending"
			case "existing-policy":
				old = policyName
			case "dangling-policy":
				if err := os.Symlink(filepath.Join(root, "absent"), dest); err != nil {
					t.Fatal(err)
				}
			}
			if old != "" {
				if err := os.WriteFile(filepath.Join(data, old), []byte("retained unmodified bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := os.Open(data)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			fd := int(dir.Fd())
			var st unix.Stat_t
			var sx unix.Statx_t
			if err := unix.Fstat(fd, &st); err != nil {
				t.Fatal(err)
			}
			if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx); err != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
				t.Fatalf("fixture mount ID unavailable: %v", err)
			}
			if mode == "locked" || mode == "startup-shared" {
				lockMode := unix.LOCK_EX
				if mode == "startup-shared" {
					lockMode = unix.LOCK_SH
				}
				if err := unix.Flock(fd, lockMode|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "wrong-root" {
				sx.Mnt_id++
			}
			if mode == "wrong-group" {
				st.Gid++
			}
			dataID := fmt.Sprintf("%d:%d:%d:%d:%d", st.Dev, st.Ino, sx.Mnt_id, st.Uid, st.Gid)
			digest := fmt.Sprintf("%x", sha256.Sum256(raw))
			if mode == "wrong-hash" {
				digest = fmt.Sprintf("%064d", 1)
			}
			args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "password-policy-install-first",
				"--file", src, "--sha256", digest, "--data", data, "--data-id", dataID, "--confirm", "import-first-policy-only"}
			if mode == "no-confirm" {
				args = args[:len(args)-2]
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			got, err := cmd.CombinedOutput()
			if mode == "empty" || mode == "prepared-tls" {
				if err != nil || !bytes.Contains(got, []byte(`"status":"first-policy-installed"`)) || !bytes.Contains(got, []byte(digest)) {
					t.Fatalf("actual first-policy CLI did not publish: %v %s", err, got)
				}
				body, err := os.ReadFile(dest)
				st, se := os.Stat(dest)
				if err != nil || se != nil || st.Mode().Perm() != 0600 || !bytes.Equal(body, raw) {
					t.Fatal("private policy bytes or mode not verified", err, se)
				}
			} else {
				if err == nil || bytes.Contains(got, []byte("first-policy-installed")) || bytes.Contains(got, raw) {
					t.Fatalf("unsafe provision error/output: %v", err)
				}
				if mode == "dangling-policy" {
					if link, err := os.Readlink(dest); err != nil || link != filepath.Join(root, "absent") {
						t.Fatal("existing alias touched", err)
					}
				} else if old != "" {
					got, err := os.ReadFile(filepath.Join(data, old))
					if err != nil || string(got) != "retained unmodified bytes" {
						t.Fatal("old data changed", err)
					}
				}
			}
			entries, err := os.ReadDir(data)
			for path, expected := range tlsInputs {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, expected) {
					t.Fatal("prepared TLS must not change", err)
				}
			}
			want := len(tlsInputs)
			if mode == "empty" || mode == "prepared-tls" || old != "" || mode == "dangling-policy" {
				want++
			}
			if err != nil || len(entries) != want {
				t.Fatal("unexpected state, lock or publication side effect", entries, err)
			}
		})
	}
}
