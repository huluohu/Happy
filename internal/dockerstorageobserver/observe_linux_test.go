//go:build linux

package dockerstorageobserver

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestObserverVersionAndCanonicalSelection(t *testing.T) {
	valid := []string{"snapshot", "1", "app", "12", "0", "44", "5"}
	if _, err := parse(valid); err != nil {
		t.Fatal(err)
	}
	for i, value := range map[int]string{0: "write", 1: "2", 2: "../../secret", 3: "0", 4: "-1", 5: "01", 6: "18446744073709551616"} {
		bad := append([]string(nil), valid...)
		bad[i] = value
		if _, err := parse(bad); err == nil {
			t.Fatalf("accepted field %d", i)
		}
	}
	if _, err := parse(append(valid, "/etc/passwd")); err == nil {
		t.Fatal("accepted an extra path")
	}
}

func TestFixtureScopesAndExactEpochMountMetadata(t *testing.T) {
	// This test invokes the private implementation with fixture paths; Observe
	// always uses the built-in paths and production uid/gid.
	base := t.TempDir()
	app, media := filepath.Join(base, "app"), filepath.Join(base, "media")
	library := filepath.Join(media, "private-files-v1")
	for _, path := range []string{app, media, library} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	type fixture struct {
		role, root, dir, leaf, data string
	}
	cases := []fixture{
		{"app", app, "", "file-folders-enrolled-v1.json", "fixture registration"},
		{"media", media, "private-files-v1", "index.json", "fixture catalog"},
	}
	proc, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	tail := strings.Fields(string(proc[bytes.LastIndexByte(proc, ')')+1:]))
	if len(tail) < 20 {
		t.Fatal("bad local proc stat")
	}
	ticks, err := strconv.ParseUint(tail[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	procName := fmt.Sprintf("%d/stat", os.Getpid())
	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			path := filepath.Join(tc.root, tc.dir, tc.leaf)
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(tc.root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			// Independent observation: kernel fdinfo mount ID and regular stat,
			// not the production statx/identity method under test.
			info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
			if err != nil {
				t.Fatal(err)
			}
			var mnt uint64
			for _, line := range strings.Split(string(info), "\n") {
				if left, right, ok := strings.Cut(line, ":"); ok && left == "mnt_id" {
					mnt, err = strconv.ParseUint(strings.TrimSpace(right), 10, 64)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			var rootStat unix.Stat_t
			if mnt == 0 || unix.Fstat(fd, &rootStat) != nil {
				t.Fatal("independent mount identity unavailable")
			}
			want := selected{tc.role, ticks, uint64(rootStat.Dev), uint64(rootStat.Ino), mnt}
			sc := scope{strings.TrimPrefix(tc.root, "/"), tc.dir, tc.leaf, 4096}
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			var frame bytes.Buffer
			call := func(s selected, who uint32, observedProc string) error {
				frame.Reset()
				return observe(s, sc, observedProc, who, gid, &frame)
			}
			if err = call(want, uid, procName); err != nil {
				t.Fatal(err)
			}
			line, payload, ok := strings.Cut(frame.String(), "\n")
			prefix := fmt.Sprintf("happy-live-storage-v1 %s %d %d %d %d ", tc.role, ticks, want.device, want.inode, mnt)
			if !ok || !strings.HasPrefix(line, prefix) || payload != tc.data {
				t.Fatal("wrong frame or bytes")
			}
			check := func(s selected, who uint32, proc string) {
				t.Helper()
				if call(s, who, proc) == nil || frame.Len() != 0 {
					t.Fatal("unsafe observation produced a frame")
				}
			}
			stale := want
			stale.epoch++
			check(stale, uid, procName)
			stale = want
			stale.mnt++
			check(stale, uid, procName)
			stale = want
			stale.inode++
			check(stale, uid, procName)
			check(want, uid+1, procName)
			check(want, uid, "0/stat")
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			check(want, uid, procName)
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(base, tc.role+"-outside")
			if err := os.Rename(path, outside); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
			check(want, uid, procName)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(outside, path); err != nil {
				t.Fatal(err)
			}
			check(want, uid, procName)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			check(want, uid, procName)
		})
	}
}

// Exercise kernel mount identities rather than changing only the expected
// integer. This fixture never mounts anything outside a private namespace.
func TestFixtureRejectsPriorWitnessAfterSameInodeRebind(t *testing.T) {
	const inside = "HAPPY_TEST_STORAGE_OBSERVER_REBIND_PRIVATE"
	const parentUser, parentMount = inside + "_USER", inside + "_MOUNT"
	userNS, ue := os.Readlink("/proc/self/ns/user")
	mountNS, me := os.Readlink("/proc/self/ns/mnt")
	if ue != nil || me != nil || userNS == "" || mountNS == "" {
		t.Skip("Linux namespace identities are unavailable")
	}
	if os.Getenv(inside) != "1" {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("Linux unshare is unavailable")
		}
		if err = exec.CommandContext(t.Context(), unshare, "-Ur", "-m", "true").Run(); err != nil {
			t.Skip("private user and mount namespace is unavailable")
		}
		cmd := exec.CommandContext(t.Context(), unshare, "-Ur", "-m", os.Args[0],
			"-test.run=^TestFixtureRejectsPriorWitnessAfterSameInodeRebind$", "-test.v")
		cmd.Env = append(os.Environ(), inside+"=1", parentUser+"="+userNS, parentMount+"="+mountNS)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("private mount witness fixture failed: %v\n%s", err, out)
		}
		return
	}

	if os.Getenv(parentUser) == "" || os.Getenv(parentMount) == "" ||
		userNS == os.Getenv(parentUser) || mountNS == os.Getenv(parentMount) {
		t.Fatal("fixture must run inside new user and mount namespaces")
	}
	base := t.TempDir()
	source, target := filepath.Join(base, "owned-media"), filepath.Join(base, "media")
	const leaf, value = "index.json", "synthetic catalog"
	for _, path := range []string{source, target} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(source, leaf), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	bind := func() {
		t.Helper()
		if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
	}
	bind()
	t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })
	open := func() fingerprint {
		t.Helper()
		dir, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the original descriptor alive through the rebind. Its mount
		// identity must not be eligible for the new name in this process.
		t.Cleanup(func() { _ = dir.Close() })
		got, err := identity(int(dir.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := open()
	procName := fmt.Sprintf("%d/stat", os.Getpid())
	proc, err := trustedProc()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(proc)
	epoch, err := processEpoch(proc, procName)
	if err != nil {
		t.Fatal(err)
	}
	sc := scope{strings.TrimPrefix(target, "/"), "", leaf, 4096}
	read := func(id fingerprint) (string, error) {
		var frame bytes.Buffer
		stamp := selected{"media", epoch, id.dev, id.ino, id.mnt}
		err := observe(stamp, sc, procName, uint32(os.Geteuid()), uint32(os.Getegid()), &frame)
		return frame.String(), err
	}
	if got, err := read(before); err != nil || !strings.HasSuffix(got, "\n"+value) {
		t.Fatal("original read-only witness did not observe the fixture", err)
	}
	if err := unix.Unmount(target, unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	bind()
	after := open()
	if before.dev != after.dev || before.ino != after.ino || before.mnt == after.mnt {
		t.Fatal("fixture did not rebind the same inode through a new mount")
	}
	if got, err := read(before); err == nil || got != "" {
		t.Fatal("observer emitted bytes on stale mount authority")
	}
	if got, err := read(after); err != nil || !strings.HasSuffix(got, "\n"+value) {
		t.Fatal("fresh fixture witness did not observe the rebound file", err)
	}
}
