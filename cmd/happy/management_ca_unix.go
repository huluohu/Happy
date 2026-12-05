//go:build linux || darwin

package main

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
)

// Open nonblocking before inspecting the retained descriptor. A pathname Stat
// followed by ordinary Open would leave a FIFO replacement race.
func readManagementPublicCA(path string) ([]byte, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "public management CA")
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("public_ca_invalid")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 {
		return nil, errors.New("public_ca_invalid")
	}
	return raw, nil
}
