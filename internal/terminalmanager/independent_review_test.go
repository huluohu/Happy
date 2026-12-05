//go:build linux

package terminalmanager

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIndependentProfileFIFORejectedWithoutWriter(t *testing.T) {
	for _, field := range []string{"executable", "directory"} {
		t.Run(field, func(t *testing.T) {
			dir := terminalPrivateDir(t)
			fifo := filepath.Join(dir, "owned-fifo")
			if err := unix.Mkfifo(fifo, 0600); err != nil {
				t.Fatal(err)
			}
			p := Profile{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: dir}
			if field == "executable" {
				p.Executable = fifo
			} else {
				p.Directory = fifo
			}
			done := make(chan error, 1)
			go func() {
				m, e := New([]Profile{p}, Limits{})
				if m != nil {
					m.Close()
				}
				done <- e
			}()
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("FIFO accepted")
				}
			case <-time.After(200 * time.Millisecond):
				// Release only our owned FIFO so failure does not leak a blocked goroutine.
				fd, e := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer unix.Close(fd)
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("owned FIFO cleanup failed")
				}
				t.Fatal("profile validation blocks indefinitely opening a FIFO before fstat")
			}
			_ = os.Geteuid()
		})
	}
}
