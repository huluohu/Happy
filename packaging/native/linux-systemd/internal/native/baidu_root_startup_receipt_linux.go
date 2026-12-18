package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"time"

	"golang.org/x/sys/unix"
)

const baiduRootStartupTTL = uint64(5 * time.Second)

var (
	errBaiduRootReceiptRefused = errors.New("baidu_root_receipt_refused")
	errBaiduRootReceiptUnknown = errors.New("baidu_root_receipt_write_unknown")
)

// Nonsecret configuration identity and approved file digests. This value
// must originate from a future separately reviewed private controller intake,
// never from the service or from falling back to an existing Activation.
type baiduRootStartupApproval struct {
	InstallID, TransactionID, BootID, ManagerSHA, PolicySHA, ProfileSHA, KeySHA string
}

type baiduRootStartupLeaf struct {
	Device, Inode, Mount, Links uint64
	Size, ChangedNS             int64
	UID, GID, Mode              uint32
}

// A future root attestor must derive this from independent manager+kernel
// observers after ManagerStart returns and while native custody is held.
// There is intentionally no producer or public reader of this evidence here.
type baiduRootStartupObservation struct {
	BootID, ManagerName, ManagerSHA, UnitSHA, LauncherSHA, ProductSHA, Cgroup string
	UID, GID, ManagerUID, ManagerPID, MainPID, ControlPID, Job                uint32
	ManagerStart, MainStart, RootMountNS, MainMountNS                         uint64
	Active, Sub                                                               string
	Invocation                                                                [16]byte
	DirectoryReadOnly                                                         bool
	Directory                                                                 baiduCredentialDirPin
	Profile, Key                                                              baiduRootStartupLeaf
}

type baiduRootStartupReceipt struct {
	Format                            string
	Activation                        Activation
	Approval                          baiduRootStartupApproval
	Original                          baiduRootStartupObservation
	IssuedBootNanos, ExpiresBootNanos uint64
}

func baiduRootStartupDigest(s string) bool {
	return hashPattern.MatchString(s) && s != "0000000000000000000000000000000000000000000000000000000000000000"
}

func checkBaiduRootStartupPrivate(a Activation, tx Transaction, installed InstallationReceipt, approved baiduRootStartupApproval) bool {
	if tx.Operation != "start" || tx.Phase != "start_intent" || tx.TerminalStatus != "" ||
		tx.GateState != "start-authorized" || !tx.CandidateMayHaveRun || tx.DesiredBoot ||
		!validID(tx.ID) || installed.InstallID == "" || installed.RetainedData || installed.Owner != tx.Owner ||
		installed.Release != tx.SelectedRelease || installed.UnitSHA256 != selectedUnitHash(tx) ||
		a.State != "start-authorized" || !matchingActivation(a, tx, installed.InstallID) ||
		approved.InstallID != a.InstallID || approved.TransactionID != a.TransactionID ||
		approved.BootID == "" || approved.BootID != a.BootID || len(tx.Attempts) == 0 {
		return false
	}
	latest := tx.Attempts[len(tx.Attempts)-1]
	return latest.Action == StartSelected && latest.Intent == "start" && latest.ObservedOutcome == "issued-unknown" &&
		baiduRootStartupDigest(approved.ManagerSHA) && baiduRootStartupDigest(approved.PolicySHA) &&
		baiduRootStartupDigest(approved.ProfileSHA) && baiduRootStartupDigest(approved.KeySHA) &&
		approved.ProfileSHA != approved.KeySHA && baiduRootStartupDigest(a.UnitSHA256) &&
		baiduRootStartupDigest(a.HelperSHA256) && baiduRootStartupDigest(a.BinarySHA256) &&
		baiduRootStartupDigest(a.ManifestSHA256)
}

func baiduRootStartupLeafMatches(leaf baiduRootStartupLeaf, dir baiduCredentialDirPin, uid, gid uint32, limit int64) bool {
	if leaf.Inode == 0 || leaf.Device != dir.Device || leaf.Mount != dir.Mount || leaf.Links != 1 ||
		leaf.ChangedNS <= 0 || leaf.Size <= 0 || leaf.Size > limit {
		return false
	}
	// The unseen root adapter must already have verified actual ACL bytes.
	return leaf.Mode == 0400 && leaf.UID == uid && leaf.GID == gid ||
		leaf.Mode == 0440 && leaf.UID == 0 && leaf.GID == 0
}

func validateBaiduRootStartupReceipt(r baiduRootStartupReceipt, live baiduRootStartupObservation, now uint64) bool {
	chownDir := live.Directory.Mode == 0500 && live.Directory.UID == live.UID && live.Directory.GID == live.GID
	aclDir := live.Directory.Mode == 0550 && live.Directory.UID == 0 && live.Directory.GID == 0
	a := r.Activation
	return r.Format == "happy-baidu-native-start-receipt-v1" && r.IssuedBootNanos > 0 &&
		r.ExpiresBootNanos > r.IssuedBootNanos && r.ExpiresBootNanos-r.IssuedBootNanos == baiduRootStartupTTL &&
		now >= r.IssuedBootNanos && now < r.ExpiresBootNanos && live == r.Original &&
		a.State == "start-authorized" && live.BootID != "" && live.BootID == a.BootID &&
		live.ManagerUID == 0 && live.ManagerPID == 1 && live.ManagerStart != 0 &&
		baiduManagerUniqueName.MatchString(live.ManagerName) && live.ManagerSHA == r.Approval.ManagerSHA &&
		live.Invocation != ([16]byte{}) && live.MainPID > 1 && live.MainStart != 0 && live.ControlPID == 0 &&
		live.RootMountNS != 0 && live.RootMountNS == live.MainMountNS && live.Job == 0 &&
		live.Active == "active" && live.Sub == "running" && live.Cgroup == baiduFixedCgroup &&
		live.UID != 0 && live.GID != 0 && live.UID == a.UID && live.GID == a.GID &&
		live.UnitSHA == a.UnitSHA256 && live.LauncherSHA == a.HelperSHA256 && live.ProductSHA == a.BinarySHA256 &&
		live.DirectoryReadOnly && live.Directory.Inode != 0 && live.Directory.Mount != 0 && (chownDir || aclDir) &&
		baiduRootStartupLeafMatches(live.Profile, live.Directory, live.UID, live.GID, 8192) &&
		baiduRootStartupLeafMatches(live.Key, live.Directory, live.UID, live.GID, 4096) &&
		live.Profile.Inode != live.Key.Inode
}

func baiduRootReceiptPaths(control, tx string) (marker, receipt string, ok bool) {
	if control != ProductionPaths().Control || !validID(tx) {
		return "", "", false
	}
	p := path.Join(control, "baidu-startup-"+tx)
	return p + "-attempt-v1", p + "-receipt-v1.json", true
}

// An exact read is observational only. In particular, data visible after a
// failing fsync must not settle a receipt into an executable authorization.
func readBaiduPrivateReceipt(fs fsAccess, name string, want []byte) bool {
	data, err := readBounded(fs, name, 16<<10)
	return err == nil && bytes.Equal(data, want)
}

// Durable marker first, one no-replace write attempt, exact readback. Unknown
// writes are never retried, repaired or removed in this transaction.
func writeBaiduRootReceiptOnce(fs fsAccess, control string, r baiduRootStartupReceipt, current func() bool) error {
	marker, receipt, ok := baiduRootReceiptPaths(control, r.Activation.TransactionID)
	if !ok || current == nil || !current() {
		return errBaiduRootReceiptRefused
	}
	if _, err := fs.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		return errBaiduRootReceiptRefused
	}
	if _, err := fs.Stat(receipt); !errors.Is(err, os.ErrNotExist) {
		return errBaiduRootReceiptRefused
	}
	want := mustJSON(r)
	mark := []byte(digest(want) + "\n")
	if err := atomicBytes(fs, marker, mark, 0600, false); err != nil || !readBaiduPrivateReceipt(fs, marker, mark) {
		return errBaiduRootReceiptUnknown
	}
	if !current() {
		return errBaiduRootReceiptRefused
	}
	if err := atomicBytes(fs, receipt, want, 0600, false); err != nil || !readBaiduPrivateReceipt(fs, receipt, want) {
		return errBaiduRootReceiptUnknown
	}
	if !current() {
		return errBaiduRootReceiptRefused
	}
	return nil
}

func baiduRootBootNanos() (uint64, bool) {
	var stamp unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &stamp) != nil || stamp.Sec < 0 || stamp.Nsec < 0 {
		return 0, false
	}
	n := uint64(stamp.Sec)*uint64(time.Second) + uint64(stamp.Nsec)
	return n, n > 0 && n < ^uint64(0)-baiduRootStartupTTL
}

// This only writes private custody. No call site is added. afterStart must be
// the exact ManagerStart result; attest is exclusively for the future root
// manager/kernel collector and may never be serviced by the unprivileged unit.
func (c *ownedCustody) publishBaiduRootStartupReceipt(ctx context.Context, approved baiduRootStartupApproval, afterStart UnitSnapshot,
	attest func(context.Context) (baiduRootStartupObservation, error),
) error {
	if os.Geteuid() != 0 || ctx == nil || ctx.Err() != nil || invalidBaiduRootStartupCustody(c) ||
		attest == nil || afterStart.ActiveState != "active" || afterStart.SubState != "running" ||
		afterStart.Job != "" || afterStart.MainPID <= 1 || afterStart.ControlGroup != baiduFixedCgroup ||
		validateBaiduSelectedUnit(afterStart) != nil {
		return errBaiduRootReceiptRefused
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(baiduRootStartupTTL))
	defer cancel()
	private := func() (Activation, bool) {
		var a Activation
		var tx Transaction
		var installed InstallationReceipt
		if c.guard() != nil || c.state != nil || ctx.Err() != nil ||
			readRecord(c, "activation.json", &a) != nil || readRecord(c, "transaction.json", &tx) != nil ||
			readRecord(c, "receipt.json", &installed) != nil || a.InstallID != c.ownership.InstallID ||
			installed.Owner != c.owner || !checkBaiduRootStartupPrivate(a, tx, installed, approved) {
			return Activation{}, false
		}
		return a, true
	}
	a, ok := private()
	if !ok {
		return errBaiduRootReceiptRefused
	}
	identity, err := attest(ctx)
	issued, valid := baiduRootBootNanos()
	if err != nil || !valid || uint64(identity.MainPID) != afterStart.MainPID {
		return errBaiduRootReceiptRefused
	}
	r := baiduRootStartupReceipt{"happy-baidu-native-start-receipt-v1", a, approved, identity, issued, issued + baiduRootStartupTTL}
	return writeBaiduRootReceiptOnce(c.fs, c.paths.Control, r, func() bool {
		a2, ok := private()
		if !ok || a2 != a {
			return false
		}
		live, err := attest(ctx)
		now, valid := baiduRootBootNanos()
		return err == nil && valid && ctx.Err() == nil && validateBaiduRootStartupReceipt(r, live, now)
	})
}

func invalidBaiduRootStartupCustody(c *ownedCustody) bool {
	return c == nil || c.paths != ProductionPaths() || c.guard() != nil || c.state != nil
}
