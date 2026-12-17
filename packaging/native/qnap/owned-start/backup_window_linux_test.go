//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type qdkBackupInput func([]byte) (int, error)

func (f qdkBackupInput) Read(b []byte) (int, error) { return f(b) }

func TestQDKBackupWindow(t *testing.T) {
	for _, mode := range []string{"steady", "busy", "missing", "unknown", "unapproved", "changed-state", "lock-replaced", "package-replaced", "media-replaced", "actor-lost", "transport-lost", "wrong-nonce", "partial", "start", "stale-review"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			pkg, app, media := filepath.Join(dir, "pkg"), filepath.Join(dir, "app"), filepath.Join(dir, "media")
			for _, name := range []string{pkg, app, media} {
				if err := os.Mkdir(name, 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(app, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			pin := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
			const marker = "happy-identity-required-v1\n"
			write("state.json", "state")
			if err := os.WriteFile(filepath.Join(media, "fixture"), []byte("media"), 0600); err != nil {
				t.Fatal(err)
			}
			write("state.json.identity-required", marker)
			write("password-policy.json", "policy")
			lockPath := filepath.Join(app, "state.json.lock")
			var peer *os.File
			if mode != "missing" {
				write("state.json.lock", "")
				var err error
				peer, err = os.Open(lockPath)
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				if mode == "busy" {
					if err := unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
						t.Fatal(err)
					}
				}
			}
			p := plan{StateSHA: pin("state"), MarkerSHA: pin(marker), PolicySHA: pin("policy")}
			p.Identity.UID = os.Geteuid()
			p.Identity.Roots[0].Path = pkg
			held, err := openDir(pkg)
			if err != nil {
				t.Fatal(err)
			}
			p.Identity.Roots[0].ID, err = mntFD(held)
			held.Close()
			if err != nil {
				t.Fatal(err)
			}
			p.Identity.Roots[1].Path = app
			p.Identity.Roots[2].Path = media
			allowed := mode != "unapproved"
			worker := retainedQNAPWorker{knownStopped: mode != "unknown", authorize: func() error {
				if !allowed {
					return errors.New("lost actor")
				}
				return nil
			}}
			entered := false
			var input bytes.Buffer
			sc := bufio.NewScanner(qdkBackupInput(func(b []byte) (int, error) {
				if worker.operations.TryLock() {
					worker.operations.Unlock()
					t.Fatal("operation gate lost before reading backup-end")
				}
				if unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("lock lost while awaiting backup-end")
				}
				return input.Read(b)
			}))
			sc.Split(qdkLauncherLines)
			nonce := ""
			released := false
			valid := true
			err = qdkBackupSession(&worker, p, sc, func(line string) error {
				if line == "backup-refused\n" {
					if entered {
						t.Fatal("refusal after hold")
					}
					return nil
				}
				if entered {
					if line != "backup-released "+nonce+"\n" || released {
						t.Fatal("unexpected release")
					}
					released = true
					return nil
				}
				nonce = strings.TrimSuffix(strings.TrimPrefix(line, "backup-held "), "\n")
				if !qdkNonce.MatchString(nonce) || line != "backup-held "+nonce+"\n" {
					t.Fatal("bad backup challenge")
				}
				entered = true
				if worker.operations.TryLock() {
					worker.operations.Unlock()
					t.Fatal("concurrent lifecycle action admitted")
				}
				if peer == nil || unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("concurrent maintenance admitted")
				}
				// Simulate two reads during the same lock interval. A
				// non-cooperating writer is not excluded by flock.
				for _, item := range []string{filepath.Join(app, "state.json"), filepath.Join(media, "fixture")} {
					if data, e := os.ReadFile(item); e != nil || len(data) == 0 {
						t.Fatal("fixture copy failed")
					}
					if unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
						t.Fatal("lost backing lock between reads")
					}
				}
				switch mode {
				case "changed-state":
					write("state.json", "other") // Advisory flock cannot stop unrelated writers.
				case "actor-lost":
					allowed = false
				case "lock-replaced":
					if e := os.Rename(lockPath, lockPath+".old"); e != nil {
						t.Fatal(e)
					}
					write("state.json.lock", "")
				case "package-replaced":
					if e := os.Rename(pkg, pkg+".old"); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(pkg, 0700); e != nil {
						t.Fatal(e)
					}
				case "media-replaced":
					if e := os.Rename(media, media+".old"); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(media, 0700); e != nil {
						t.Fatal(e)
					}
				case "transport-lost":
					return nil // EOF before the matching release.
				case "wrong-nonce":
					bad := "a"
					if nonce[0] == 'a' {
						bad = "b"
					}
					input.WriteString("backup-end " + bad + nonce[1:] + "\n")
					return nil
				case "partial":
					input.WriteString("backup-end " + nonce)
					return nil
				case "start":
					input.WriteString("start\n")
					return nil
				case "stale-review":
					valid = false
				}
				input.WriteString("backup-end " + nonce + "\n")
				return nil
			}, func() bool { return valid })
			if released != (mode == "steady") || (err != nil) != (entered && !released) {
				t.Fatalf("wrong result %v", err)
			}
			if entered != (mode != "busy" && mode != "missing" && mode != "unknown" && mode != "unapproved") {
				t.Fatal("incorrect window admission")
			}
			if mode == "missing" {
				if _, e := os.Stat(lockPath); !os.IsNotExist(e) {
					t.Fatal("must not create missing lock")
				}
			}
			if entered && unix.Flock(int(peer.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
				t.Fatal("flock leaked")
			}
			if !worker.operations.TryLock() {
				t.Fatal("action gate leaked")
			}
			worker.operations.Unlock()
		})
	}
}
