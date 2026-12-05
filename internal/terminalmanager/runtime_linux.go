//go:build linux

// Package terminalmanager runs immutable operator-selected terminal profiles.
// A PTY/process group is not an OS sandbox: profiles retain the service UID's
// filesystem authority. Never accept process configuration from a browser.
package terminalmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Open first with nonblocking flags, then inspect the retained descriptor. A
// pre-open path stat would both race replacement and fail to prevent FIFO hangs.
func openProfileDescriptor(path string, directory bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func New(profiles []Profile, limits Limits) (*Manager, error) {
	if os.Geteuid() == 0 {
		return nil, ErrUnavailable
	}
	if len(profiles) < 1 || len(profiles) > 16 {
		return nil, ErrInvalid
	}
	if limits.Duration == 0 {
		limits.Duration = 5 * time.Minute
	}
	if limits.OutputBytes == 0 {
		limits.OutputBytes = 1 << 20
	}
	if limits.InputBytes == 0 {
		limits.InputBytes = 1 << 20
	}
	if limits.Duration < time.Millisecond || limits.Duration > 10*time.Minute || limits.OutputBytes < 1 || limits.OutputBytes > 8<<20 || limits.InputBytes < 1 || limits.InputBytes > 1<<20 {
		return nil, ErrInvalid
	}
	m := &Manager{profiles: map[string]preparedProfile{}, limits: limits, sessions: map[*Session]bool{}, done: make(chan struct{})}
	good := false
	defer func() {
		if !good {
			for _, p := range m.profiles {
				p.executable.Close()
				p.directory.Close()
			}
		}
	}()
	for _, p := range profiles {
		if len(p.Name) < 1 || len(p.Name) > 64 || strings.ContainsAny(p.Name, "/\\ \t\r\n\x00") || !filepath.IsAbs(p.Executable) || !filepath.IsAbs(p.Directory) || len(p.Args) > 16 {
			return nil, ErrInvalid
		}
		if _, ok := m.profiles[p.Name]; ok {
			return nil, ErrInvalid
		}
		for _, a := range p.Args {
			if len(a) > 256 || strings.ContainsRune(a, 0) {
				return nil, ErrInvalid
			}
		}
		executable, e := openProfileDescriptor(p.Executable, false)
		if e != nil {
			return nil, ErrInvalid
		}
		digest, e := programDigest(executable)
		if e != nil {
			executable.Close()
			return nil, ErrInvalid
		}
		directory, e := openProfileDescriptor(p.Directory, true)
		if e != nil {
			executable.Close()
			return nil, ErrInvalid
		}
		st, e := directory.Stat()
		if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			executable.Close()
			directory.Close()
			return nil, ErrInvalid
		}
		p.Args = append([]string(nil), p.Args...)
		identity, ok := st.Sys().(*syscall.Stat_t)
		if !ok || identity.Uid != uint32(os.Geteuid()) {
			executable.Close()
			directory.Close()
			return nil, ErrInvalid
		}
		raw, _ := json.Marshal(struct {
			Name, Digest string
			Args         []string
			Dev, Ino     uint64
		}{p.Name, digest, p.Args, uint64(identity.Dev), identity.Ino})
		h := sha256.Sum256(raw)
		m.profiles[p.Name] = preparedProfile{p, executable, directory, Descriptor{p.Name, digest, hex.EncodeToString(h[:])}}
	}
	good = true
	return m, nil
}
func validSize(rows, cols uint16) bool { return rows >= 2 && rows <= 300 && cols >= 2 && cols <= 500 }
func (m *Manager) Start(parent context.Context, name string, rows, cols uint16) (*Session, error) {
	if parent == nil || parent.Err() != nil || !validSize(rows, cols) {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	p, ok := m.profiles[name]
	if !ok {
		return nil, ErrInvalid
	}
	if len(m.sessions) >= 2 {
		return nil, ErrLimit
	}
	if digest, e := programDigest(p.executable); e != nil || digest != p.descriptor.ProgramSHA256 {
		return nil, ErrUnavailable
	}
	info, err := p.directory.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrUnavailable
	}
	owner, valid := info.Sys().(*syscall.Stat_t)
	if !valid || owner.Uid != uint32(os.Geteuid()) {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(parent, m.limits.Duration)
	cmd := exec.Command("/proc/self/fd/3", p.Args...)
	cmd.Args[0] = "happy-terminal-" + p.Name
	cmd.ExtraFiles = []*os.File{p.executable}
	cmd.Dir = "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(int(p.directory.Fd()))
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"TERM=xterm-256color", "LANG=C.UTF-8"}
	f, e := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if e != nil {
		cancel()
		return nil, ErrUnavailable
	}
	fd := int(f.Fd())
	if e = unix.SetNonblock(fd, true); e != nil {
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		cancel()
		return nil, ErrUnavailable
	}
	s := &Session{file: f, fd: fd, cmd: cmd, cancel: cancel, done: make(chan struct{}), pumpDone: make(chan struct{}), output: make(chan []byte, 16), limits: m.limits}
	s.release = func() { m.mu.Lock(); delete(m.sessions, s); m.mu.Unlock() }
	m.sessions[s] = true
	go s.pump(ctx)
	go func() {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			if !s.ended {
				s.revoked = true
				_ = cmd.Process.Kill()
			}
			s.mu.Unlock()
		case <-s.done:
		}
	}()
	go func() {
		var si unix.Siginfo
		for {
			e = unix.Waitid(unix.P_PID, cmd.Process.Pid, &si, unix.WEXITED|unix.WNOWAIT, nil)
			if e != unix.EINTR {
				break
			}
		}
		if e == nil {
			_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		} else {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		s.mu.Lock()
		s.ended = true
		s.mu.Unlock()
		select {
		case <-s.pumpDone:
		case <-time.After(250 * time.Millisecond):
			cancel()
			s.mu.Lock()
			s.revoked = true
			s.closed = true
			_ = s.file.Close()
			s.mu.Unlock()
			<-s.pumpDone
		}
		s.mu.Lock()
		if ctx.Err() != nil {
			s.revoked = true
		}
		s.closed = true
		_ = s.file.Close()
		revoked := s.revoked
		s.mu.Unlock()
		cancel()
		if revoked {
			for b := range s.output {
				clear(b)
			}
		}
		close(s.done)
	}()
	return s, nil
}
func (s *Session) pump(ctx context.Context) {
	defer close(s.pumpDone)
	defer close(s.output)
	total := 0
	for {
		b := make([]byte, 4096)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		n, e := unix.Read(s.fd, b)
		s.mu.Unlock()
		if n > 0 {
			total += n
			if total > s.limits.OutputBytes {
				s.cancel()
				return
			}
			select {
			case s.output <- b[:n]:
			case <-ctx.Done():
				return
			default:
				s.cancel()
				return
			}
		}
		if e != nil && e != unix.EAGAIN && e != unix.EWOULDBLOCK && e != unix.EINTR {
			return
		}
		if n == 0 && e == nil {
			return
		}
		if n <= 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
}
func (s *Session) Read(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, ErrInvalid
	}
	select {
	case b, ok := <-s.output:
		s.mu.Lock()
		closed := s.revoked
		s.mu.Unlock()
		if closed {
			clear(b)
			return nil, ErrClosed
		}
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (s *Session) Input(b []byte) error {
	if len(b) < 1 || len(b) > 4096 {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ended {
		return ErrClosed
	}
	if s.inputBytes+len(b) > s.limits.InputBytes {
		s.cancel()
		return ErrLimit
	}
	n, e := unix.Write(s.fd, b)
	s.inputBytes += n
	if e != nil || n != len(b) {
		s.cancel()
		return ErrUnavailable
	}
	return nil
}
func (s *Session) Resize(rows, cols uint16) error {
	if !validSize(rows, cols) {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ended {
		return ErrClosed
	}
	return unix.IoctlSetWinsize(s.fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
}
func (s *Session) Close() {
	s.mu.Lock()
	s.revoked = true
	stop, transportDone := s.transportStop, s.transportDone
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.cancel()
	<-s.done
	for b := range s.output {
		clear(b)
	}
	if transportDone != nil {
		<-transportDone
	}
	s.releaseOnce.Do(s.release)
}
func (s *Session) Exited() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		done := m.done
		m.mu.Unlock()
		<-done
		return
	}
	m.closed = true
	var sessions []*Session
	for s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.Close()
	}
	for _, p := range m.profiles {
		p.executable.Close()
		p.directory.Close()
	}
	close(m.done)
}

func programDigest(f *os.File) (string, error) {
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 128<<20 || st.Mode().Perm()&0111 == 0 || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return "", ErrInvalid
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid == uint32(os.Geteuid()) || unix.Faccessat(int(f.Fd()), "", unix.W_OK, unix.AT_EACCESS|unix.AT_EMPTY_PATH) != unix.EACCES {
		return "", ErrInvalid
	}
	if n, e := unix.Fgetxattr(int(f.Fd()), "security.capability", nil); e != unix.ENODATA && e != unix.ENOTSUP || n > 0 {
		return "", ErrInvalid
	}
	h := sha256.New()
	n, e := io.Copy(h, io.NewSectionReader(f, 0, st.Size()))
	if e != nil || n != st.Size() {
		return "", ErrInvalid
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (m *Manager) Profiles() []Descriptor {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Descriptor{}
	if m.closed {
		return out
	}
	for _, p := range m.profiles {
		out = append(out, p.descriptor)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
