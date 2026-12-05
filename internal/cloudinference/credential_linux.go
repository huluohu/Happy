//go:build linux

package cloudinference

import (
	"bytes"
	"os"

	"golang.org/x/sys/unix"
)

const maxCredential = 512

// OpenFromFD validates an explicitly inherited non-standard descriptor via a
// private duplicate. On refusal it never changes or closes the caller FD. A
// successful open consumes the explicitly supplied original descriptor too.
// Call this before creating listener/application-owned file descriptors.
func OpenFromFD(fd int) (*Provider, error) {
	if fd < 3 || fd > 1<<20 || !inheritedFD(fd) {
		return nil, ErrUnavailable
	}
	owned, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer unix.Close(owned)
	var before, after, source unix.Stat_t
	if unix.Fstat(owned, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uint32(os.Geteuid()) ||
		before.Nlink != 1 || (before.Mode&07777 != 0400 && before.Mode&07777 != 0600) ||
		before.Size < 24 || before.Size > maxCredential+1 {
		return nil, ErrUnavailable
	}
	raw := make([]byte, int(before.Size))
	defer clear(raw)
	for pos := 0; pos < len(raw); {
		n, err := unix.Pread(owned, raw[pos:], int64(pos))
		if err != nil || n == 0 {
			return nil, ErrUnavailable
		}
		pos += n
	}
	key := bytes.TrimSuffix(raw, []byte("\n"))
	if !validCredential(key) ||
		unix.Fstat(owned, &after) != nil || !sameCredentialFile(before, after) ||
		!inheritedFD(fd) || unix.Fstat(fd, &source) != nil || !sameCredentialFile(before, source) {
		return nil, ErrUnavailable
	}
	_ = unix.Close(fd)
	return newProvider(key, fixedClient()), nil
}

func inheritedFD(fd int) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil && flags&unix.FD_CLOEXEC == 0
}

func sameCredentialFile(a, b unix.Stat_t) bool {
	return a.Ino == b.Ino && a.Dev == b.Dev && a.Mode == b.Mode && a.Uid == b.Uid &&
		a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func validCredential(key []byte) bool {
	if len(key) < 24 || len(key) > maxCredential {
		return false
	}
	for _, c := range key {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
