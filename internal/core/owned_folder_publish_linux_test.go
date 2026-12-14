//go:build linux

package core

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxFolderRegistrationPublication(t *testing.T) {
	for _, mode := range []string{"move", "legacy-double-link", "symlink", "replaced-lock"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			c, err := OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			final := filepath.Join(dir, ownedFolderRegistrationName)
			prior := filepath.Join(dir, ".folders-enrollment-prior")
			old := []byte("prior registration")
			if err := os.WriteFile(prior, old, 0600); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "legacy-double-link":
				err = os.Link(prior, final)
			case "symlink":
				err = os.Symlink(prior, final)
			case "replaced-lock":
				lock := filepath.Join(dir, "state.json.lock")
				if err = os.Rename(lock, lock+".retained"); err != nil {
					t.Fatal(err)
				}
				err = os.WriteFile(lock, nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if _, err = unix.InotifyAddWatch(fd, dir, unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
				t.Fatal(err)
			}
			raw := []byte("new registration")
			// Ordinary enrollment without a requested receipt must also be protected.
			err = c.publishFolderRegistration(raw, nil)
			if got, e := os.ReadFile(prior); e != nil || !bytes.Equal(got, old) {
				t.Fatal("prior contents changed")
			}
			if mode != "move" {
				if err == nil {
					t.Fatal("accepted invalid publication")
				}
				info, e := os.Lstat(final)
				switch mode {
				case "legacy-double-link":
					src, se := os.Lstat(prior)
					if e != nil || se != nil || !os.SameFile(src, info) || singleLink(info) {
						t.Fatal("legacy registration changed")
					}
				case "symlink":
					if e != nil || info.Mode()&os.ModeSymlink == 0 {
						t.Fatal("symlink changed")
					}
				case "replaced-lock":
					if !os.IsNotExist(e) {
						t.Fatal("published after losing custody")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// An interrupted Link+Remove can strand two names. Require a move event
			// for the final entry, not just a single link by the time we reopen it.
			var buf [4096]byte
			n, err := unix.Read(fd, buf[:])
			if err != nil {
				t.Fatal(err)
			}
			moved := false
			for pos := 0; pos+unix.SizeofInotifyEvent <= n; {
				mask := binary.NativeEndian.Uint32(buf[pos+4:])
				size := int(binary.NativeEndian.Uint32(buf[pos+12:]))
				pos += unix.SizeofInotifyEvent
				if size < 0 || size > n-pos {
					t.Fatal("invalid watch event")
				}
				if string(bytes.TrimRight(buf[pos:pos+size], "\x00")) == ownedFolderRegistrationName {
					if mask&unix.IN_MOVED_TO == 0 {
						t.Fatal("non-atomic registration publication")
					}
					moved = true
				}
				pos += size
			}
			if !moved {
				t.Fatal("missing registration move")
			}
		})
	}
}
