//go:build linux

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var (
	errPackageBusy     = errors.New("QNAP package is busy; launch or removal review refused")
	errRemovalUnproved = errors.New("QNAP package lock was available; no independent installation or stopped-worker proof; removal refused")
)

// All approved local supervisors must serialize on the installation itself,
// even if they received different application mounts. This read-only handle
// is O_CLOEXEC. It is not a durable ledger or evidence about an orphaned child.
type packageLease struct {
	dir   *os.File
	pkg   root
	owner roleOwner
}

func claimPackageLease(pkg root) (*packageLease, error) {
	dir, err := openDir(pkg.Path)
	if err != nil {
		return nil, err
	}
	owner, err := rootOwner(dir)
	if err != nil || owner.mode&0022 != 0 || (owner.uid != 0 && int(owner.uid) != os.Geteuid()) {
		dir.Close()
		return nil, errors.New("unsafe QNAP installation custody")
	}
	lease := &packageLease{dir, pkg, owner}
	if err = lease.check(); err == nil {
		err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = errPackageBusy
		}
	}
	if err == nil {
		err = lease.check()
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return lease, nil
}

func (l *packageLease) check() error {
	rows, err := mounts()
	if err != nil {
		return err
	}
	return recheckRole(l.pkg.Path, l.dir, l.pkg, l.owner, rows)
}

// Authenticate the independently pinned actor/owner pair, but do not launch
// an inspection process, write an app slot or access the user library here.
func claimReviewedPackage(args []string) (plan, *packageLease, error) {
	p, err := selectSupervisorPlan(args, func(p plan) error {
		if err := validateReviewedIdentity(p); err != nil {
			return err
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil || !bootRE.MatchString(p.Identity.Boot) || string(boot) != p.Identity.Boot+"\n" {
			return errors.New("stale QNAP package review")
		}
		return nil
	})
	if err != nil {
		return plan{}, nil, err
	}
	lease, err := claimPackageLease(p.Identity.Roots[0])
	return p, lease, err
}

// Diagnostic only. Never feed an idle lock back to QDK as a stop or remove
// receipt. A future trusted manager must retain this same exclusion through
// its independent durable state transition and every destructive step.
func checkRemovalLease(args []string) error {
	_, lease, err := claimReviewedPackage(args)
	if err != nil {
		return err
	}
	defer lease.dir.Close()
	return errRemovalUnproved
}
