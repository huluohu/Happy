//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const stockPolicy = `{"version":1,"source":"Owned synthetic policy","license":"CC0 fixture","entries":["synthetic denylisted value"]}`

// TestOpenWrtFirstPolicyActorChild is entered only by the credential-dropping
// fixture with its fixed test-program path. Assert the kernel credentials
// there, before invoking the same CLI dispatcher as the real Happy command.
func TestOpenWrtFirstPolicyActorChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[2] != "--" || os.Args[3] != "first-policy-actor-fixture" {
		return
	}
	if len(os.Args) < 7 || os.Args[6] != passwordPolicyFirstCommand {
		t.Fatal("first-policy test actor has an unexpected command")
	}
	uid, uidErr := strconv.Atoi(os.Args[4])
	gid, gidErr := strconv.Atoi(os.Args[5])
	groups, groupErr := os.Getgroups()
	nnp, nnpErr := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	capErr := unix.Capget(&hdr, &caps[0])
	realUID, effectiveUID, savedUID := unix.Getresuid()
	realGID, effectiveGID, savedGID := unix.Getresgid()
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 || os.Getuid() != uid || realUID != uid ||
		effectiveUID != uid || savedUID != uid || realGID != gid || effectiveGID != gid || savedGID != gid ||
		groupErr != nil || len(groups) != 0 || nnpErr != nil || nnp != 1 ||
		capErr != nil || caps != [2]unix.CapUserData{} {
		t.Fatal("first-policy fixture did not enter the dedicated non-root actor")
	}
	os.Args = append([]string{"happy"}, os.Args[6:]...)
	flag.CommandLine = flag.NewFlagSet("happy", flag.ExitOnError)
	if err := run(); err != nil {
		fmt.Fprint(os.Stderr, err.Error())
		os.Exit(17)
	}
	os.Exit(0)
}

func TestOpenWrtFirstPolicyCommandBeforeOwnerEnrollment(t *testing.T) {
	optIn := os.Getenv("HAPPY_TEST_OPENWRT_HOSTED_ACTOR") == "1"
	if os.Geteuid() == 0 {
		if optIn {
			t.Fatal("owned hosted first-policy fixture must never run as root")
		}
		t.Skip("requires dedicated test user; never exercise writes as root")
	}
	uid, gid := os.Getuid(), os.Getgid()
	groups, err := os.Getgroups()
	if err != nil || uid <= 0 || gid <= 0 || os.Geteuid() != uid || os.Getegid() != gid {
		t.Fatalf("cannot verify non-root fixture identity: %v", err)
	}
	extraGroups := false
	for _, group := range groups {
		extraGroups = extraGroups || group != gid
	}
	ref := os.Getenv("GITHUB_REF")
	trustedRef := ref == "refs/heads/main" || (strings.HasPrefix(ref, "refs/tags/v") && os.Getenv("GITHUB_REF_PROTECTED") == "true")
	if optIn && (os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_REPOSITORY") != "huluohu/Happy" || os.Getenv("GITHUB_EVENT_NAME") != "push" || !trustedRef) {
		t.Fatal("dedicated actor setup is restricted to the explicitly opted-in owned GitHub-hosted push")
	}
	modes := []string{"empty", "prepared-tls", "unsafe-tls", "wrong-root", "wrong-group", "wrong-hash", "malformed", "source-alias", "retained-state", "retained-owner", "pending", "existing-policy", "dangling-policy", "locked", "startup-shared", "no-confirm"}
	if extraGroups {
		modes = append([]string{"supplementary-groups"}, modes...)
		t.Logf("test process has supplementary groups outside its primary GID: %d:%d %v", uid, gid, groups)
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			if extraGroups && !optIn && mode != "supplementary-groups" {
				t.Skip("dedicated-role case needs a non-root process with only its primary group; direct supplementary-group refusal still runs")
			}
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
			if extraGroups && mode != "supplementary-groups" {
				// Only this isolated Go test executable is passed to the stock
				// credential tool. sudo never runs either Go or Happy as root.
				program, err := os.Executable()
				if err != nil || !filepath.IsAbs(program) {
					t.Fatalf("cannot resolve the current test executable: %v", err)
				}
				roleArgs := []string{"-n", "--", "/usr/bin/setpriv", "--reuid=" + strconv.Itoa(uid), "--regid=" + strconv.Itoa(gid),
					"--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs", "--reset-env",
					"--", program, "-test.run=^TestOpenWrtFirstPolicyActorChild$", "--", "first-policy-actor-fixture", strconv.Itoa(uid), strconv.Itoa(gid)}
				cmd = exec.CommandContext(t.Context(), "/usr/bin/sudo", append(roleArgs, args[2:]...)...)
			}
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
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 17 || string(got) != "first_password_policy_unavailable" {
					t.Fatalf("unsafe provision did not refuse in Happy: %v %s", err, got)
				}
				if mode == "supplementary-groups" {
					if _, err := os.Lstat(dest); !os.IsNotExist(err) {
						t.Fatal("supplementary group refusal changed the policy path", err)
					}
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
