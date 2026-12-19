package native

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const baiduProductHandoff = "/run/happy-baidu-native-start-v1.sock"

type baiduProductLease struct {
	l     *net.UnixListener
	inode os.FileInfo
}

func validBaiduHandoffParent() bool {
	run, err := os.Lstat("/run")
	if err != nil || !run.IsDir() || run.Mode().Perm()&0022 != 0 {
		return false
	}
	root, ok := run.Sys().(*syscall.Stat_t)
	return ok && root.Uid == 0 && root.Gid == 0
}

func observeBaiduProductHandoff(o Owner) (os.FileInfo, bool) {
	if !validBaiduHandoffParent() {
		return nil, false
	}
	info, err := os.Lstat(baiduProductHandoff)
	if err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0660 {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return info, ok && st.Uid == 0 && st.Gid == o.GID && st.Nlink == 1
}

func openBaiduProductLease(o Owner) (*baiduProductLease, error) {
	if os.Geteuid() != 0 || o.UID == 0 || o.GID == 0 || !validBaiduHandoffParent() {
		return nil, errBaiduRootReceiptRefused
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: baiduProductHandoff, Net: "unix"})
	if err != nil {
		return nil, errBaiduRootReceiptRefused
	}
	l.SetUnlinkOnClose(false)
	info, err := os.Lstat(baiduProductHandoff)
	lease := &baiduProductLease{l: l, inode: info}
	if err != nil || os.Chown(baiduProductHandoff, 0, int(o.GID)) != nil ||
		os.Chmod(baiduProductHandoff, 0660) != nil {
		lease.Close()
		return nil, errBaiduRootReceiptRefused
	}
	got, ok := observeBaiduProductHandoff(o)
	if !ok || !os.SameFile(info, got) {
		lease.Close()
		return nil, errBaiduRootReceiptRefused
	}
	return lease, nil
}

func (l *baiduProductLease) Close() {
	l.l.Close()
	if l.inode != nil {
		now, err := os.Lstat(baiduProductHandoff)
		if err == nil && os.SameFile(now, l.inode) {
			_ = os.Remove(baiduProductHandoff)
		}
	}
}

func (l *baiduProductLease) deliver(ctx context.Context, raw []byte, want baiduRootStartupObservation) error {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || len(raw) == 0 || len(raw) > 16<<10 || l.l.SetDeadline(deadline) != nil {
		return errBaiduRootReceiptRefused
	}
	c, err := l.l.AcceptUnix()
	if err != nil {
		return errBaiduRootReceiptRefused
	}
	defer c.Close()
	if c.SetDeadline(deadline) != nil {
		return errBaiduRootReceiptRefused
	}
	who, err := baiduBusPeer(c)
	if err != nil || who.Pid != int32(want.MainPID) || who.Uid != want.UID || who.Gid != want.GID {
		return errBaiduRootReceiptRefused
	}
	p, ok := baiduReadRootProc(want.MainPID, want.ProductSHA)
	if !ok || p.Actor.Start != want.MainStart || p.Actor.Cgroup != want.Cgroup || p.MountNSInode != want.MainMountNS {
		return errBaiduRootReceiptRefused
	}
	n, err := c.Write(raw)
	if err != nil || n != len(raw) || c.CloseWrite() != nil {
		return errBaiduRootReceiptUnknown
	}
	return nil
}

func readBaiduProductLease(ctx context.Context, a Activation) (baiduRootStartupReceipt, error) {
	bad := func() (baiduRootStartupReceipt, error) { return baiduRootStartupReceipt{}, errBaiduRootReceiptRefused }
	o := Owner{UID: a.UID, GID: a.GID}
	before, ok := observeBaiduProductHandoff(o)
	if !ok {
		return bad()
	}
	cc, err := (&net.Dialer{}).DialContext(ctx, "unix", baiduProductHandoff)
	if err != nil {
		return bad()
	}
	defer cc.Close()
	c, ok := cc.(*net.UnixConn)
	if !ok {
		return bad()
	}
	deadline, d := ctx.Deadline()
	who, err := baiduBusPeer(c)
	now, valid := observeBaiduProductHandoff(o)
	if !d || err != nil || who.Pid <= 1 || who.Uid != 0 || who.Gid != 0 ||
		!valid || !os.SameFile(before, now) || c.SetDeadline(deadline) != nil {
		return bad()
	}
	raw, err := io.ReadAll(io.LimitReader(c, (16<<10)+1))
	if err != nil || len(raw) == 0 || len(raw) > 16<<10 || ctx.Err() != nil {
		return bad()
	}
	return decodeBaiduProductReceipt(raw, a)
}

// The internal receipt uses the exact canonical encoding originally written
// by the locked controller. Reject unknown, duplicate, case-alias, short
// arrays and noncanonical fields via an exact round trip; never accept an
// alternate encoding for a previous activation.
func decodeBaiduProductReceipt(raw []byte, a Activation) (baiduRootStartupReceipt, error) {
	var receipt baiduRootStartupReceipt
	if len(raw) == 0 || len(raw) > 16<<10 || json.Unmarshal(raw, &receipt) != nil ||
		!bytes.Equal(raw, mustJSON(receipt)) || receipt.Activation != a ||
		receipt.Approval.InstallID != a.InstallID || receipt.Approval.TransactionID != a.TransactionID || receipt.Approval.BootID != a.BootID ||
		!validateBaiduRootStartupReceipt(receipt, receipt.Original, receipt.IssuedBootNanos) {
		return baiduRootStartupReceipt{}, errBaiduRootReceiptRefused
	}
	return receipt, nil
}

func credentialLeafMatchesReceipt(v baiduCredentialLeafObservation, r baiduRootStartupLeaf) bool {
	st := v.Stat
	return uint64(st.Dev) == r.Device && st.Ino == r.Inode && v.Mount == r.Mount && uint64(st.Nlink) == r.Links &&
		st.Size == r.Size && st.Ctim.Sec*1e9+st.Ctim.Nsec == r.ChangedNS && st.Uid == r.UID && st.Gid == r.GID && uint32(st.Mode&07777) == r.Mode
}

// ReadBaiduManagedForProduct is valid only for the exact executable and
// invocation already checked by the root-owned manager transaction.
func ReadBaiduManagedForProduct(parent context.Context) (out cloudstorage.BaiduManagedReadOnlyMaterial, err error) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	reader, err := newServiceReader(renderBaiduManagedOptInUnit)
	if err != nil {
		return out, errBaiduRootReceiptRefused
	}
	s := reader.(*linuxServiceReader)
	s.product = true
	a, err := s.ReadActivation(ctx)
	boot, be := bootID()
	if err != nil || be != nil || boot != a.BootID || a.State != "start-authorized" {
		return out, errBaiduRootReceiptRefused
	}
	r, err := s.VerifySelected(ctx, a)
	if err != nil {
		return out, errBaiduRootReceiptRefused
	}
	receipt, err := readBaiduProductLease(ctx, a)
	self, ok := baiduUnitSelf()
	now, good := baiduRootBootNanos()
	want := receipt.Original
	if err != nil || !ok || !good || !validateBaiduRootStartupReceipt(receipt, want, now) ||
		self.PID != want.MainPID || self.Start != want.MainStart || self.Cgroup != want.Cgroup ||
		self.UID != want.UID || self.GID != want.GID || receipt.Approval.InstallID != a.InstallID ||
		receipt.Approval.TransactionID != a.TransactionID || receipt.Approval.BootID != a.BootID {
		return out, errBaiduRootReceiptRefused
	}
	mount, err := namespaceInode("/proc/self/ns/mnt")
	if err != nil || mount != want.MainMountNS {
		return out, errBaiduRootReceiptRefused
	}
	conn, err := connectBaiduRootStockBus(ctx)
	if err != nil {
		return out, errBaiduRootReceiptRefused
	}
	defer conn.Close()
	still := func() bool {
		fresh, e := s.ReadActivation(ctx)
		n, ok := baiduRootBootNanos()
		return e == nil && fresh == a && ok && validateBaiduRootStartupReceipt(receipt, want, n)
	}
	pin := baiduUnitPin{Launcher: r.Directory + "/happy", UID: a.UID, GID: a.GID, Invocation: want.Invocation}
	err = withBaiduPinnedStartupSources(ctx, conn, syscall.Ucred{Pid: 1}, pin, want.Directory,
		func(ctx context.Context, sources baiduHeldStartupSources) error {
			if !still() || !credentialLeafMatchesReceipt(sources.ProfileObject, want.Profile) ||
				!credentialLeafMatchesReceipt(sources.KeyObject, want.Key) {
				return errBaiduRootReceiptRefused
			}
			read := func(src io.ReaderAt, size int64) ([]byte, bool) {
				raw := make([]byte, size+1)
				n, err := src.ReadAt(raw, 0)
				if int64(n) != size || err != io.EOF {
					clear(raw)
					return nil, false
				}
				return raw[:size], true
			}
			profile, ok := read(sources.Profile, want.Profile.Size)
			if !ok {
				return errBaiduRootReceiptRefused
			}
			defer clear(profile)
			key, ok := read(sources.Key, want.Key.Size)
			if !ok || !still() {
				clear(key)
				return errBaiduRootReceiptRefused
			}
			defer clear(key)
			got, err := cloudstorage.DecodeBaiduManagedReadOnlyMaterial(profile, key, receipt.Approval.ProfileSHA, receipt.Approval.KeySHA)
			if err != nil || !still() {
				return errBaiduRootReceiptRefused
			}
			out = got
			return nil
		})
	if err != nil {
		out = cloudstorage.BaiduManagedReadOnlyMaterial{}
	}
	return out, err
}
