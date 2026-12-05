//go:build linux

package cloudflaredmanager

import (
	"golang.org/x/sys/unix"
	"path/filepath"
	"testing"
	"time"
)

func TestBinaryDescriptorFIFORejectsWithoutWriter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "owned-fifo")
	if e := unix.Mkfifo(p, 0600); e != nil {
		t.Fatal(e)
	}
	done := make(chan bool, 1)
	go func() {
		f, e := openBinaryDescriptor(p)
		if f != nil {
			f.Close()
		}
		done <- e != nil
	}()
	select {
	case rejected := <-done:
		if !rejected {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(200 * time.Millisecond):
		fd, e := unix.Open(p, unix.O_RDWR|unix.O_NONBLOCK, 0)
		if e == nil {
			defer unix.Close(fd)
		}
		<-done
		t.Fatal("FIFO blocked")
	}
}
