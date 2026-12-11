//go:build linux

package dockerstorageobserver

import (
	"bytes"
	"fmt"
	"os"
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
