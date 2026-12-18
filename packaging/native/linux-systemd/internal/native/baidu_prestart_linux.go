package native

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"regexp"
	"sync/atomic"
)

// This is an unwired admission contract. It is not a Linux evidence collector,
// service command, or authorization on its own. A future adapter must capture
// the observations from authenticated manager and held kernel descriptors,
// not configuration text, environment, or caller input.
const baiduPrestartUnit = "happy.service"
const baiduPrestartCgroup = "/system.slice/" + baiduPrestartUnit

var errBaiduPrestartRefused = errors.New("baidu_prestart_refused")
var baiduManagerUniqueName = regexp.MustCompile(`^:[0-9]{1,16}\.[0-9]{1,16}$`)

type baiduPrestartPolicy struct {
	Boot, Invocation                 [16]byte
	ManagerSHA, UnitSHA, LauncherSHA [32]byte
	ProductSHA, ProfileSHA, KeySHA   [32]byte
	UID, GID                         uint32
	StartJob                         uint64
	ReadOnlyApproved                 bool // independent installer intake and pins
}

type baiduPrestartFile struct {
	Device, Inode, Mount uint64
	Size                 int64
	UID, GID, Links      uint32
	Regular              bool
	Mode                 uint32
}

type baiduPrestartObservation struct {
	Boot, Invocation                          [16]byte
	ManagerPID, ManagerStarted                uint64
	ManagerUID                                uint32
	ManagerSHA                                [32]byte
	ManagerConnection                         string
	ManagerAuthenticated                      bool
	UnitSHA                                   [32]byte
	Unit, UnitForSelf, UnitType               string
	ExecStartExact, HasOverrides, Transient   bool
	Cgroup, KernelCgroup                      string
	UID, GID                                  uint32
	SelfPID, MainPID, SelfStarted, ControlPID uint64
	LauncherSHA, ProductSHA                   [32]byte
	ProductDevice, ProductInode               uint64
	Active, Sub, JobType                      string
	Job, CredentialMount                      uint64
	CredentialMountReadOnly                   bool
	Profile, Key                              baiduPrestartFile
}

func validBaiduPrestartFile(f baiduPrestartFile, o baiduPrestartObservation, limit int64) bool {
	return f.Regular && f.Links == 1 && f.Mode == 0400 && f.UID == o.UID && f.GID == o.GID &&
		f.Inode != 0 && f.Mount == o.CredentialMount && f.Size > 0 && f.Size <= limit
}

func admitBaiduPrestart(p baiduPrestartPolicy, o baiduPrestartObservation) bool {
	if !p.ReadOnlyApproved || p.Boot == ([16]byte{}) || p.Invocation == ([16]byte{}) ||
		p.UID == 0 || p.GID == 0 || p.ProfileSHA == p.KeySHA {
		return false
	}
	for _, pin := range [][32]byte{p.ManagerSHA, p.UnitSHA, p.LauncherSHA, p.ProductSHA, p.ProfileSHA, p.KeySHA} {
		if pin == ([32]byte{}) {
			return false
		}
	}
	if !o.ManagerAuthenticated || o.ManagerPID != 1 || o.ManagerUID != 0 || o.ManagerStarted == 0 ||
		!baiduManagerUniqueName.MatchString(o.ManagerConnection) || o.ManagerSHA != p.ManagerSHA ||
		o.Boot != p.Boot || o.Invocation != p.Invocation ||
		o.Unit != baiduPrestartUnit || o.UnitForSelf != baiduPrestartUnit || o.UnitType != "exec" ||
		!o.ExecStartExact || o.HasOverrides || o.Transient || o.UnitSHA != p.UnitSHA ||
		o.Cgroup != baiduPrestartCgroup || o.KernelCgroup != baiduPrestartCgroup ||
		o.SelfPID <= 1 || o.MainPID != o.SelfPID || o.SelfStarted == 0 || o.ControlPID != 0 || o.UID != p.UID || o.GID != p.GID ||
		o.LauncherSHA != p.LauncherSHA || o.ProductSHA != p.ProductSHA || o.ProductInode == 0 ||
		!o.CredentialMountReadOnly || o.CredentialMount == 0 ||
		!validBaiduPrestartFile(o.Profile, o, 8192) || !validBaiduPrestartFile(o.Key, o, 4096) ||
		o.Profile.Device != o.Key.Device || o.Profile.Inode == o.Key.Inode {
		return false
	}
	if o.Active == "activating" {
		return o.Sub == "start" && p.StartJob != 0 && o.Job == p.StartJob && o.JobType == "start"
	}
	return o.Active == "active" && o.Sub == "running" && o.Job == 0 && o.JobType == ""
}

func sameBaiduPrestartObservation(before, after baiduPrestartObservation) bool {
	if before.Active == "active" && after.Active != "active" {
		return false
	}
	before.Active, before.Sub, before.Job, before.JobType = "", "", 0, ""
	after.Active, after.Sub, after.Job, after.JobType = "", "", 0, ""
	return before == after
}

func readBaiduPrestart(reader io.ReaderAt, length int64, pin [32]byte) ([]byte, bool) {
	b := make([]byte, int(length)+1)
	n, err := reader.ReadAt(b, 0)
	if int64(n) != length || err != io.EOF || sha256.Sum256(b[:length]) != pin {
		clear(b)
		return nil, false
	}
	return b[:length], true
}

// Inputs and launch are fixed held-descriptor operations supplied by an
// eventual trusted adapter. No worker, string/path parser, output, retry or
// alternative operation is available here. A returning launch must not retain
// the bytes; the caller must bind its exec descriptor to the observed product.
type baiduPrestartExecutor struct{ used atomic.Bool }

func (e *baiduPrestartExecutor) run(ctx context.Context, p baiduPrestartPolicy,
	observe func(context.Context) (baiduPrestartObservation, error), profile, key io.ReaderAt,
	launch func(context.Context, []byte, []byte) error) error {
	if !e.used.CompareAndSwap(false, true) || ctx == nil || ctx.Err() != nil || observe == nil || profile == nil || key == nil || launch == nil {
		return errBaiduPrestartRefused
	}
	before, err := observe(ctx)
	if err != nil || ctx.Err() != nil || !admitBaiduPrestart(p, before) {
		return errBaiduPrestartRefused
	}
	check := func() (baiduPrestartObservation, bool) {
		if ctx.Err() != nil {
			return baiduPrestartObservation{}, false
		}
		o, err := observe(ctx)
		return o, err == nil && ctx.Err() == nil && admitBaiduPrestart(p, o) && sameBaiduPrestartObservation(before, o)
	}
	doc, ok := readBaiduPrestart(profile, before.Profile.Size, p.ProfileSHA)
	if !ok {
		return errBaiduPrestartRefused
	}
	defer clear(doc)
	mid, ok := check()
	if !ok {
		return errBaiduPrestartRefused
	}
	before = mid
	secret, ok := readBaiduPrestart(key, mid.Key.Size, p.KeySHA)
	if !ok {
		return errBaiduPrestartRefused
	}
	defer clear(secret)
	if _, ok = check(); !ok || ctx.Err() != nil || launch(ctx, doc, secret) != nil {
		return errBaiduPrestartRefused
	}
	return nil
}
