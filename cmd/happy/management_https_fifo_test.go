//go:build linux || darwin

package main

import (
	"golang.org/x/sys/unix"
	"path/filepath"
	"testing"
	"time"
)

func TestManagementHTTPSProbeRejectsFIFOWithoutWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-ca.pem")
	if e := unix.Mkfifo(path, 0600); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- checkManagementHTTPS("127.0.0.1:16666", "https://localhost:16666", path) }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(300 * time.Millisecond):
		// Release the old blocked Open so the failing regression leaves no goroutine.
		fd, e := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK, 0)
		if e == nil {
			unix.Close(fd)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("probe still blocked")
		}
		t.Fatal("FIFO blocked before HTTP timeout")
	}
}
