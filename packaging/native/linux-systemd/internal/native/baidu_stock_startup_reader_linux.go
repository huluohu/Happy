package native

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
)

// Boxed reader/leaf mapping only. No command, issuer or privilege is added.
// Stock ACL metadata remains root-owned and is not passed off as chown.
type baiduHeldStartupSources struct {
	Profile, Key  *baiduHeldStartupSource
	ProfileObject baiduCredentialLeafObservation
	KeyObject     baiduCredentialLeafObservation
}

type baiduHeldStartupReadGate struct {
	mu     sync.Mutex
	ctx    context.Context
	check  func() bool // composed only from the original manager lease + directory pin
	next   uint8
	closed bool
}

type baiduHeldStartupSource struct {
	gate     *baiduHeldStartupReadGate
	file     *os.File
	object   baiduCredentialLeafObservation
	uid, gid uint32
	position uint8
	limit    int64
}

func (g *baiduHeldStartupReadGate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}

// Exact call shape of readBaiduPrestart: one read at zero to the original
// length plus one EOF probe. No alternate offset, partial success or replay.
func (r *baiduHeldStartupSource) ReadAt(dst []byte, offset int64) (int, error) {
	fail := func() (int, error) {
		clear(dst)
		return 0, errBaiduPrestartRefused
	}
	if r == nil || r.gate == nil {
		return fail()
	}
	g := r.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fail()
	}
	g.closed = true // success is the sole route that advances the one-shot gate
	size := r.object.Stat.Size
	if g.ctx == nil || g.ctx.Err() != nil || g.check == nil || g.next >= 2 ||
		g.next != r.position || offset != 0 || size <= 0 || size > r.limit || int64(len(dst)) != size+1 {
		return fail()
	}
	check := func() bool {
		if g.ctx.Err() != nil || !g.check() {
			return false
		}
		now, ok := inspectBaiduCredentialLeaf(r.file, r.uid, r.gid, r.limit)
		return ok && now.Mount == r.object.Mount && baiduFDStatSame(now.Stat, r.object.Stat)
	}
	if !check() {
		return fail()
	}
	n, err := r.file.ReadAt(dst, 0)
	if int64(n) != size || err != io.EOF || !check() || g.ctx.Err() != nil {
		return fail()
	}
	clear(dst[n:])
	g.next++
	g.closed = g.next >= 2
	return n, io.EOF
}

// The input pin must already have come from independent root custody for
// this exact active invocation; this function does not create or derive it.
// Once the real original manager is established, open only the fixed trusted
// directory and the two leaves from it. The callback cannot keep an active
// reader after the callback exits. This function is not wired to an executor.
func withBaiduPinnedStartupSources(parent context.Context, c *net.UnixConn, peer syscall.Ucred, p baiduUnitPin,
	pin baiduCredentialDirPin, use func(context.Context, baiduHeldStartupSources) error,
) error {
	return withBaiduInstalledUnit(parent, c, peer, p,
		func(ctx context.Context, _ baiduInstalledUnit, manager func() (baiduInstalledUnit, error)) error {
			if use == nil {
				return errBaiduUnitRefused
			}
			dir, err := openBaiduFixedCredentialDirectory(pin, p.UID, p.GID)
			if err != nil {
				return errBaiduUnitRefused
			}
			defer dir.Close()
			profile, key, err := openBaiduFixedCredentialLeaves(dir, pin, p.UID, p.GID)
			if err != nil {
				return errBaiduUnitRefused
			}
			defer profile.Close()
			defer key.Close()
			a, good := inspectBaiduCredentialLeaf(profile, p.UID, p.GID, 8192)
			b, valid := inspectBaiduCredentialLeaf(key, p.UID, p.GID, 4096)
			if !good || !valid || a.Mount != pin.Mount || b.Mount != pin.Mount ||
				uint64(a.Stat.Dev) != pin.Device || uint64(b.Stat.Dev) != pin.Device || a.Stat.Ino == b.Stat.Ino {
				return errBaiduUnitRefused
			}
			gate := &baiduHeldStartupReadGate{ctx: ctx, check: func() bool {
				if !baiduStillFixedCredentialDirectory(dir, pin, p.UID, p.GID) {
					return false
				}
				_, err := manager()
				return err == nil && baiduStillFixedCredentialDirectory(dir, pin, p.UID, p.GID)
			}}
			defer gate.close()
			pair := baiduHeldStartupSources{
				Profile:       &baiduHeldStartupSource{gate, profile, a, p.UID, p.GID, 0, 8192},
				Key:           &baiduHeldStartupSource{gate, key, b, p.UID, p.GID, 1, 4096},
				ProfileObject: a,
				KeyObject:     b,
			}
			return use(ctx, pair)
		})
}
