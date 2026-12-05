//go:build linux

package native

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

type linuxHost struct {
	owner  Owner
	active *ownedCustody
}

func NewControllerHost() (ControllerHost, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root_controller_required")
	}
	return &linuxHost{}, nil
}

func localAccount(fs *linuxFS, owner Owner) (AccountObservation, error) {
	a := AccountObservation{Name: owner.Name, SupplementaryGroups: []uint32{}}
	passwd, e := readBounded(fs, "/etc/passwd", 1<<20)
	if e != nil {
		return a, e
	}
	group, e := readBounded(fs, "/etc/group", 1<<20)
	if e != nil {
		return a, e
	}
	nss, e := readBounded(fs, "/etc/nsswitch.conf", 64<<10)
	if e != nil {
		return a, e
	}
	return parseLocalAccount(owner, passwd, group, nss)
}

func (h *linuxHost) OpenOwned(ctx context.Context, paths Paths, owner Owner, purpose Purpose) (Custody, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root_controller_required")
	}
	if paths != ProductionPaths() {
		return nil, errors.New("fixed_paths_required")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	fs := &linuxFS{paths: paths, owner: owner, anchors: map[string]ObjectIdentity{}}
	if _, e := localAccount(fs, owner); e != nil {
		return nil, e
	}
	c, e := openOwnedFS(fs, paths, owner, purpose, func() (HostSnapshot, error) { return h.Observe(ctx) })
	h.active = c
	return c, e
}

type flockLease struct {
	fd     int
	closed bool
}

func (l *flockLease) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	return unix.Flock(l.fd, unix.LOCK_UN)
}

var _ ControllerHost = (*linuxHost)(nil)

func (h *linuxHost) ReadOwned(ctx context.Context, p Paths, o Owner) (OwnedReader, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	fs := h.filesystem()
	if _, e := localAccount(fs, o); e != nil {
		return nil, e
	}
	return readOwnedFS(fs, p, o)
}
func (h *linuxHost) BeginInstall(ctx context.Context, p Paths, o Owner, tx Transaction) (Custody, error) {
	if os.Geteuid() != 0 || p != ProductionPaths() {
		return nil, errors.New("root_fixed_paths_required")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	fs := h.filesystem()
	if _, e := localAccount(fs, o); e != nil {
		return nil, e
	}
	c, e := openOwnedFSWithTransaction(fs, p, o, NewInstall, func() (HostSnapshot, error) { return h.Observe(ctx) }, &tx)
	h.active = c
	return c, e
}
func (h *linuxHost) OpenInstallSettlement(ctx context.Context, p Paths, o Owner, id string) (Custody, error) {
	if os.Geteuid() != 0 || p != ProductionPaths() {
		return nil, errors.New("root_fixed_paths_required")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	fs := h.filesystem()
	if _, e := localAccount(fs, o); e != nil {
		return nil, e
	}
	c, e := openInitialSettlementFS(fs, p, o, id, func() (HostSnapshot, error) { return h.Observe(ctx) })
	h.active = c
	return c, e
}
