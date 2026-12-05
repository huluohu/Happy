//go:build linux

package cloudflaredmanager

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

func nativeBinary(f *os.File) error {
	st, e := f.Stat()
	if e != nil {
		return ErrUnavailable
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (v.Uid != 0 && v.Uid != uint32(os.Geteuid())) || v.Nlink != 1 || !safeExecutableMode(st.Mode()) {
		return ErrUnavailable
	}
	return nil
}
func nativeELF(b [20]byte) bool {
	if string(b[:4]) != "\x7fELF" || b[4] != 2 || b[5] != 1 {
		return false
	}
	machine := binary.LittleEndian.Uint16(b[18:])
	return runtime.GOARCH == "amd64" && machine == 62 || runtime.GOARCH == "arm64" && machine == 183
}
func duplicateBinary(f *os.File) (*os.File, error) {
	fd, e := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "verified-cloudflared"), nil
}
func sealedConfig(raw []byte) (*os.File, error) {
	fd, e := unix.MemfdCreate("happy-cloudflared-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "private-cloudflared-config")
	good := false
	defer func() {
		if !good {
			f.Close()
		}
	}()
	if _, e = f.Write(raw); e != nil {
		return nil, e
	}
	if e = f.Chmod(0400); e != nil {
		return nil, e
	}
	if _, e = f.Seek(0, 0); e != nil {
		return nil, e
	}
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); e != nil {
		return nil, e
	}
	good = true
	return f, nil
}
func prepareProcess(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		// os.Process retains native identity. Do not signal a numeric process group
		// from the context watcher after Cmd.Wait might already have reaped it.
		return cmd.Process.Signal(syscall.SIGTERM)
	}

	return nil
}
func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// Observe the direct child's exit without reaping it. Its unreaped PID keeps
// the process-group identity reserved until group cleanup and Cmd.Wait follow.
func awaitProcessExit(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return ErrUnavailable
	}
	for {
		var info unix.Siginfo
		e := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if e == unix.EINTR {
			continue
		}
		return e
	}
}

// Open retained descriptor without a blocking FIFO or symlink race between path
// admission and open. Every later invocation still rechecks custody and digest.
func openBinaryDescriptor(path string) (*os.File, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "verified-cloudflared")
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
