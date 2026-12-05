//go:build linux && (amd64 || arm64)

package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const maxQuarkOwnedProcessSize = 32 << 20

type quarkBoundedWriter struct {
	buf    bytes.Buffer
	limit  int
	cancel context.CancelFunc
}

func (w *quarkBoundedWriter) Write(b []byte) (int, error) {
	if len(b) > w.limit-w.buf.Len() {
		w.cancel()
		return 0, ErrIncomplete
	}
	return w.buf.Write(b)
}

// Only the measured bytes are executable: their sealed image, not the path,
// is passed to exec. ELF interpreters, scripts and changed files fail closed.
func quarkSealProcess(ctx context.Context, s QuarkOwnedProcessSpec) (result *os.File, err error) {
	if ctx.Err() != nil {
		return nil, ErrScope
	}
	fd, e := unix.Open(s.Executable, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrScope
	}
	source := os.NewFile(uintptr(fd), "quark-pinned-source")
	defer source.Close()
	st, e := source.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 64 || st.Size() > maxQuarkOwnedProcessSize ||
		st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0100 == 0 {
		return nil, ErrScope
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 || (stat.Uid != uint32(os.Geteuid()) && stat.Uid != 0) {
		return nil, ErrScope
	}
	m, e := unix.MemfdCreate("happy-owned-quark-reader", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, ErrUnsupported
	}
	f := os.NewFile(uintptr(m), "quark-sealed-executable")
	defer func() {
		if result == nil {
			_ = f.Close()
		}
	}()
	hash := sha256.New()
	n, e := io.Copy(io.MultiWriter(hash, f), io.NewSectionReader(source, 0, st.Size()))
	if e != nil || n != st.Size() || !bytes.Equal(hash.Sum(nil), s.SHA256[:]) || ctx.Err() != nil {
		return nil, ErrScope
	}
	if e = f.Chmod(0500); e != nil {
		return nil, ErrScope
	}
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); e != nil {
		return nil, ErrUnsupported
	}
	p, e := elf.NewFile(f)
	if e != nil {
		return nil, ErrScope
	}
	defer p.Close()
	machine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		machine = elf.EM_AARCH64
	}
	if p.Data != elf.ELFDATA2LSB || p.Class != elf.ELFCLASS64 || p.Type != elf.ET_EXEC || p.Machine != machine {
		return nil, ErrScope
	}
	for _, segment := range p.Progs {
		if segment.Type == elf.PT_INTERP || segment.Type == elf.PT_DYNAMIC {
			return nil, ErrScope
		}
	}
	return f, nil
}

func quarkOwnedProcessRunner(spec QuarkOwnedProcessSpec) (QuarkOwnedRunner, error) {
	probe, e := quarkSealProcess(context.Background(), spec)
	if e != nil {
		return nil, e
	}
	_ = probe.Close()
	if spec.Supervisor != "" {
		p, e := quarkSealProcess(context.Background(), QuarkOwnedProcessSpec{Executable: spec.Supervisor, SHA256: spec.SupervisorSHA256})
		if e != nil {
			return nil, e
		}
		_ = p.Close()
	}
	return func(ctx context.Context, op, id string, stage *os.Root) (string, []byte, error) {
		if !quarkScheduleAllowed(ctx) || stage == nil || !filepath.IsAbs(stage.Name()) || !quarkIdentifier(id) || id == "0" ||
			(op != "browse" && op != "download") {
			return "", nil, ErrScope
		}
		f, e := quarkSealProcess(ctx, spec)
		if e != nil {
			return "", nil, e
		}
		defer f.Close()
		call, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		stdout := quarkBoundedWriter{limit: 2 * (quarkMaxLine + 1), cancel: stop}
		if op == "download" {
			stdout.limit = maxMetadata
		}
		stderr := quarkBoundedWriter{limit: 4096, cancel: stop}
		cmd := exec.CommandContext(call, "/proc/self/fd/3", op, id)
		cmd.Dir = stage.Name()
		cmd.Env = []string{"HOME=.", "LANG=C", "TZ=UTC"}
		cmd.ExtraFiles = []*os.File{f}
		if spec.Supervisor != "" {
			s, e := quarkSealProcess(call, QuarkOwnedProcessSpec{Executable: spec.Supervisor, SHA256: spec.SupervisorSHA256})
			if e != nil {
				return "", nil, e
			}
			defer s.Close()
			// The supervisor is FD 3, the exact reader is FD 4, and
			// one blank artifact is FD 5. The worker does not open paths.
			rel := "catalogue/result.jsonl"
			if op == "download" {
				name, ok := spec.FileNames[id]
				if !ok {
					return "", nil, ErrScope
				}
				rel = filepath.Join("download", name)
			}
			if e := stage.Mkdir(filepath.Dir(rel), 0700); e != nil {
				return "", nil, ErrProvider
			}
			artifact, e := stage.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return "", nil, ErrProvider
			}
			defer artifact.Close()
			cmd.ExtraFiles = []*os.File{s, f, artifact}
			// Fixed positional args remain operation + approved ID only.
		}
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = time.Second
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		e = cmd.Run()
		clear(stderr.buf.Bytes())
		if e != nil || call.Err() != nil || !quarkScheduleAllowed(ctx) {
			clear(stdout.buf.Bytes())
			return "", nil, ErrProvider
		}
		bucket := ""
		if op == "browse" {
			bucket = "catalogue"
		}
		return bucket, stdout.buf.Bytes(), nil
	}, nil
}
