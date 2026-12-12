//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const packageActorFormat = "happy-qnap-package-actor-v1"

type approvedPackageActor struct {
	Format    string `json:"format"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	ReviewSHA string `json:"reviewSHA256"`
}

func readApprovedPackageActor(path, pin string) (approvedPackageActor, error) {
	var actor approvedPackageActor
	bad := errors.New("invalid independent QNAP actor approval")
	if !canonical(path) || !shaRE.MatchString(pin) || os.Geteuid() <= 0 || os.Getegid() <= 0 {
		return actor, bad
	}
	dirPath := filepath.Dir(path)
	dir, err := openDir(dirPath)
	if err != nil {
		return actor, bad
	}
	defer dir.Close()
	before, err := statStamp(dir)
	if err != nil || !secureOwner(os.Geteuid(), before.mode, before.uid, 0700) || int(before.gid) != os.Getegid() {
		return actor, bad
	}
	f, err := openChild(dir, filepath.Base(path), 0600, os.Geteuid())
	if err != nil {
		return actor, bad
	}
	defer f.Close()
	fileBefore, err := statStamp(f)
	if err != nil || int(fileBefore.gid) != os.Getegid() || fileBefore.size <= 0 || fileBefore.size > 4096 {
		return actor, bad
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	got := sha256.Sum256(b)
	fileAfter, statErr := statStamp(f)
	if err != nil || statErr != nil || fileBefore != fileAfter || int64(len(b)) != fileBefore.size ||
		hex.EncodeToString(got[:]) != pin || decode(b, &actor) != nil ||
		unchangedDir(dirPath, dir, before) != nil {
		return actor, bad
	}
	canon, err := json.Marshal(actor)
	if err != nil || !bytes.Equal(b, append(canon, '\n')) || actor.Format != packageActorFormat ||
		actor.UID <= 0 || actor.UID != os.Geteuid() || actor.GID <= 0 || actor.GID != os.Getegid() ||
		!shaRE.MatchString(actor.ReviewSHA) {
		return actor, bad
	}
	return actor, nil
}

// Check through the already-established package user only. The QDK caller may
// be privileged; this function does not lower privileges, adopt an OS actor or
// turn the review into a grant to create or start a managed worker.
func checkWithApprovedPackageActor(actorPath, actorPin, reviewPath, reviewPin string, stdout io.Writer, inspect func(plan) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	actor, err := readApprovedPackageActor(actorPath, actorPin)
	if err != nil {
		return err
	}
	if actor.ReviewSHA != reviewPin {
		return errors.New("owner review differs from independently approved QNAP actor")
	}
	groups, err := os.Getgroups()
	if err != nil {
		return errors.New("QNAP actor groups unavailable")
	}
	for _, group := range groups {
		if group != actor.GID {
			return errors.New("unreviewed QNAP actor supplementary group")
		}
	}
	if err := liveCustody(actor.UID, actor.GID); err != nil {
		return err
	}
	return runWithReview([]string{"--check-start", reviewPath, reviewPin}, stdout, func(p plan) error {
		if p.Identity.UID != actor.UID || p.Identity.GID != actor.GID {
			return errors.New("owner review is for a different QNAP actor")
		}
		return inspect(p)
	})
}
