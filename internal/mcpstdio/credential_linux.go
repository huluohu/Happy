//go:build linux

package mcpstdio

import (
	"io"
	"os"
	"syscall"
	"time"
)

func LoadCredentialFile(path string) (Credential, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return Credential{}, errUnavailable
	}
	return readCredentialOwned(os.NewFile(uintptr(fd), "mcp-credential"), false)
}
func LoadCredentialFD(fd uintptr) (Credential, error) {
	if fd < 3 {
		return Credential{}, errUnavailable
	}
	// Own the supplied descriptor, but register a fresh descriptor with the
	// poller: the supplied fd may already have been wrapped by Go's os.File.
	owned, err := syscall.Dup(int(fd))
	if err != nil {
		syscall.Close(int(fd))
		return Credential{}, errUnavailable
	}
	syscall.CloseOnExec(owned)
	defer syscall.Close(int(fd))
	fd = uintptr(owned)
	var st syscall.Stat_t
	if e := syscall.Fstat(int(fd), &st); e != nil {
		syscall.Close(int(fd))
		return Credential{}, errUnavailable
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFIFO {
		if e := syscall.SetNonblock(int(fd), true); e != nil {
			syscall.Close(int(fd))
			return Credential{}, errUnavailable
		}
	}
	f := os.NewFile(fd, "mcp-credential")
	if f == nil {
		return Credential{}, errUnavailable
	}
	return readCredentialOwned(f, true)
}
func readCredentialOwned(f *os.File, allowPipe bool) (Credential, error) {
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return Credential{}, errUnavailable
	}
	if info.Mode().IsRegular() {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Getuid()) || (info.Mode().Perm() != 0600 && info.Mode().Perm() != 0400) || info.Size() > 4096 {
			return Credential{}, errUnavailable
		}
	} else if allowPipe && info.Mode()&os.ModeNamedPipe != 0 {
		if e = f.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
			return Credential{}, errUnavailable
		}
	} else {
		return Credential{}, errUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	defer clear(raw)
	if e != nil || len(raw) > 4096 {
		return Credential{}, errUnavailable
	}
	return ParseCredential(raw)
}

// PrepareStdio duplicates only inherited pipe endpoints and enrolls the owned
// duplicates in Go's poller. This is not a fallback to an unbounded writer.
// Setting O_NONBLOCK affects the shared pipe description; the launcher must not
// concurrently use these standard streams outside the MCP run.
func PrepareStdio(inFD, outFD uintptr) (io.ReadCloser, DeadlineWriter, error) {
	openPipe := func(fd uintptr) (*os.File, error) {
		var st syscall.Stat_t
		if e := syscall.Fstat(int(fd), &st); e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return nil, errUnavailable
		}
		owned, e := syscall.Dup(int(fd))
		if e != nil {
			return nil, errUnavailable
		}
		syscall.CloseOnExec(owned)
		if e = syscall.SetNonblock(owned, true); e != nil {
			syscall.Close(owned)
			return nil, errUnavailable
		}
		f := os.NewFile(uintptr(owned), "mcp-stdio")
		if f == nil {
			syscall.Close(owned)
			return nil, errUnavailable
		}
		return f, nil
	}
	in, e := openPipe(inFD)
	if e != nil {
		return nil, nil, e
	}
	out, e := openPipe(outFD)
	if e != nil {
		in.Close()
		return nil, nil, e
	}
	if e = out.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
		in.Close()
		out.Close()
		return nil, nil, errUnavailable
	}
	return in, out, nil
}
