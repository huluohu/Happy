//go:build linux

package core

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestACMEVaultOwnedFIFOAndSymlinkRejectedWithoutBlocking(t *testing.T) {
	for _, mode := range []string{"master-fifo", "lock-fifo", "master-symlink", "lock-symlink"} {
		t.Run(mode, func(t *testing.T) {
			path, master, b := acmeVaultFixture(t)
			target := master
			if mode == "lock-fifo" || mode == "lock-symlink" {
				target = filepath.Join(path, "vault.lock")
			}
			if mode == "master-fifo" || mode == "master-symlink" {
				if e := os.Rename(master, master+"-original"); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "master-fifo" || mode == "lock-fifo" {
				if e := syscall.Mkfifo(target, 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.Symlink(master+"-original", target); e != nil {
					t.Fatal(e)
				}
			}
			done := make(chan error, 1)
			go func() {
				v, e := CreateACMEVault(path, master, b)
				if e == nil {
					v.Close()
				}
				done <- e
			}()
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("unsafe fixture admitted")
				}
			case <-time.After(time.Second):
				t.Fatal("owned special input blocked")
			}
		})
	}
}
