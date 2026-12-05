//go:build linux && amd64

package localai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"syscall"
)

type asset struct {
	path, digest     string
	original, sealed *os.File
	info             os.FileInfo
	executable       bool
	max              int64
}

func safeInfo(i os.FileInfo, executable bool) bool {
	if i == nil || !i.Mode().IsRegular() || i.Mode().Perm()&0022 != 0 || i.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && (s.Uid == 0 || s.Uid == uint32(os.Geteuid())) && s.Nlink == 1 && (!executable || i.Mode().Perm()&0100 != 0)
}
func sameInfo(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Ctim == y.Ctim && x.Nlink == y.Nlink
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}
func openAsset(ctx context.Context, path, digest string, executable bool, max int64) (*asset, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "localai-source")
	a := &asset{path: path, digest: digest, original: f, executable: executable, max: max}
	good := false
	defer func() {
		if !good {
			a.close()
		}
	}()
	st, e := f.Stat()
	if e != nil || !safeInfo(st, executable) || st.Size() < 4 || st.Size() > max {
		return nil, ErrUnavailable
	}
	a.info = st
	var header [20]byte
	n, _ := f.ReadAt(header[:], 0)
	if executable {
		if n < 20 || string(header[:4]) != "\x7fELF" || header[4] != 2 || header[5] != 1 || header[18] != 62 || header[19] != 0 {
			return nil, ErrUnavailable
		}
	} else if string(header[:4]) != "GGUF" {
		return nil, ErrUnavailable
	}
	mem, e := unix.MemfdCreate("happy-localai-asset", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, ErrUnavailable
	}
	a.sealed = os.NewFile(uintptr(mem), "localai-snapshot")
	h := sha256.New()
	count, e := io.Copy(io.MultiWriter(a.sealed, h), contextReader{ctx, io.NewSectionReader(f, 0, st.Size())})
	if e != nil || count != st.Size() || hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, ErrUnavailable
	}
	mode := os.FileMode(0400)
	if executable {
		mode = 0500
	}
	if a.sealed.Chmod(mode) != nil {
		return nil, ErrUnavailable
	}
	if _, e = unix.FcntlInt(a.sealed.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); e != nil {
		return nil, ErrUnavailable
	}
	if e = a.check(ctx); e != nil {
		return nil, e
	}
	good = true
	return a, nil
}
func (a *asset) check(ctx context.Context) error {
	before, e := a.original.Stat()
	if e != nil || !sameInfo(a.info, before) || !safeInfo(before, a.executable) {
		return ErrUnavailable
	}
	path, e := os.Lstat(a.path)
	if e != nil || !sameInfo(before, path) {
		return ErrUnavailable
	}
	h := sha256.New()
	n, e := io.Copy(h, contextReader{ctx, io.NewSectionReader(a.original, 0, before.Size())})
	if e != nil || n != before.Size() || hex.EncodeToString(h.Sum(nil)) != a.digest {
		return ErrUnavailable
	}
	after, e := a.original.Stat()
	path, pe := os.Lstat(a.path)
	if e != nil || pe != nil || !sameInfo(before, after) || !sameInfo(after, path) {
		return ErrUnavailable
	}
	return nil
}
func (a *asset) close() {
	if a == nil {
		return
	}
	if a.original != nil {
		a.original.Close()
	}
	if a.sealed != nil {
		a.sealed.Close()
	}
}
