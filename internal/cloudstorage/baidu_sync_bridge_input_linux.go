//go:build linux

package cloudstorage

import (
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Docker exec hands its child an inherited pipe. Go deliberately leaves a
// blocking inherited descriptor outside its poller. Duplicate and register
// that dedicated descriptor so retiring the approved socket wakes the
// stdin pump even while the host still has its write end open.
func cancellableBaiduBridgeInput(input io.ReadCloser) (io.ReadCloser, error) {
	original, ok := input.(*os.File)
	if !ok {
		return input, nil
	}
	info, err := original.Stat()
	if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return nil, ErrInvalid
	}
	fd, err := unix.FcntlInt(original.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, ErrProvider
	}
	if unix.SetNonblock(fd, true) != nil {
		_ = unix.Close(fd)
		return nil, ErrProvider
	}
	pollable := os.NewFile(uintptr(fd), "owned-baidu-sync-input")
	if pollable == nil {
		_ = unix.Close(fd)
		return nil, ErrProvider
	}
	if pollable.SetReadDeadline(time.Time{}) != nil {
		_ = pollable.Close()
		return nil, ErrProvider
	}
	_ = original.Close()
	return pollable, nil
}
