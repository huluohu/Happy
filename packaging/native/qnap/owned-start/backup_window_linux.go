//go:build linux

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"golang.org/x/sys/unix"
)

// The local launcher alone may pause for an external backup. This neither
// publishes an archive nor grants authority to install a replacement package.
func withQDKBackupWindow(w *retainedQNAPWorker, p plan, wait func() error) error {
	w.operations.Lock()
	defer w.operations.Unlock()
	stopped := func() error {
		s, err := w.status()
		if err != nil || s != qnapWorkerStopped {
			return errors.New("known stopped QNAP worker required for backup")
		}
		return nil
	}
	if err := stopped(); err != nil {
		return err
	}
	packagePath, dataPath, mediaPath := p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path
	pkg, err := openDir(packagePath)
	if err != nil {
		return err
	}
	defer pkg.Close()
	pkgPin, err := statStamp(pkg)
	if err != nil || pkgPin.mount != p.Identity.Roots[0].ID {
		return errors.New("reviewed QNAP package mount differs")
	}
	app, err := openDir(dataPath)
	if err != nil {
		return err
	}
	defer app.Close()
	media, err := openDir(mediaPath)
	if err != nil {
		return err
	}
	defer media.Close()
	mediaPin, err := statStamp(media)
	if err != nil {
		return err
	}
	const name = "state.json.lock"
	lock, err := openChild(app, name, 0600, p.Identity.UID)
	if err != nil {
		return err
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("QNAP application has another maintenance owner")
	}
	pin, err := statStamp(lock)
	if err != nil || pin.size > 128 {
		return errors.New("QNAP maintenance lock invalid")
	}
	verify := func() error {
		if err := stopped(); err != nil {
			return err
		}
		named, err := openChild(app, name, 0600, p.Identity.UID)
		if err != nil {
			return err
		}
		defer named.Close()
		now, err := statStamp(named)
		if err != nil || now != pin {
			return errors.New("QNAP maintenance lock changed")
		}
		if err := unchangedDir(packagePath, pkg, pkgPin); err != nil {
			return errors.New("QNAP backup package root changed")
		}
		// Detect a replaced root; callers still have to exclude other writers
		// within user subdirectories and independently verify their backup.
		return unchangedDir(mediaPath, media, mediaPin)
	}
	return withOwnerFiles(dataPath, app, p.Identity.UID, ownerPins{State: p.StateSHA, Marker: p.MarkerSHA, Policy: p.PolicySHA}, func() error {
		if err := verify(); err != nil {
			return err
		}
		if err := wait(); err != nil {
			return err
		}
		return verify()
	})
}

// A single foreground call spans the external copy. No file lock is
// acquired or released by a second short-lived invocation.
func qdkBackupSession(w *retainedQNAPWorker, p plan, sc *bufio.Scanner, emit func(string) error, current func() bool) error {
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return err
	}
	nonce := hex.EncodeToString(challenge[:])
	entered := false
	err := withQDKBackupWindow(w, p, func() error {
		if !current() {
			return errors.New("QNAP backup review no longer current")
		}
		entered = true
		if err := emit("backup-held " + nonce + "\n"); err != nil {
			return err
		}
		if !sc.Scan() || sc.Text() != "backup-end "+nonce || !current() {
			return errors.New("QNAP backup interrupted; discard copy and review retained slot")
		}
		return nil
	})
	if !entered {
		return emit("backup-refused\n")
	}
	if err != nil {
		return err
	}
	return emit("backup-released " + nonce + "\n")
}
