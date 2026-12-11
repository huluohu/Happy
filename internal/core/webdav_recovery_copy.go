package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"happy.local/happy/internal/webdavservice"
)

// RecoverNativeWebDAVCopy runs only while the matching original data directory
// is offline. It reads one committed registered storage domain and never
// installs a gateway configuration or changes any file in the source.
func RecoverNativeWebDAVCopy(ctx context.Context, source, output, resource, expected string) (webdavservice.CommittedCopyReview, error) {
	deny := func() (webdavservice.CommittedCopyReview, error) {
		return webdavservice.CommittedCopyReview{}, fail("webdav_recovery_unavailable")
	}
	canonical := func(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" }
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || !canonical(source) || !webdavResourceID(resource) ||
		(expected == "") != (output == "") || (output != "" && (!canonical(output) || !validWOLHex(expected, 64))) {
		return deny()
	}
	src, e := openLocalPrivateInputRoot(source)
	if e != nil {
		return deny()
	}
	defer src.Close()
	var dest *os.Root
	var outputInfo os.FileInfo
	if output != "" {
		a, e := filepath.EvalSymlinks(source)
		if e != nil {
			return deny()
		}
		b, e := filepath.EvalSymlinks(output)
		if e != nil {
			return deny()
		}
		below := func(a, b string) bool { return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) }
		if below(a, b) || below(b, a) {
			return deny()
		}
		dest, e = openLocalPrivateInputRoot(output)
		if e != nil {
			return deny()
		}
		defer dest.Close()
		outputInfo, e = dest.Stat(".")
		if e != nil {
			return deny()
		}
	}
	lock, e := existingFolderReadLock(src)
	if e != nil {
		return deny()
	}
	defer lock.Close()
	lockInfo, e := lock.Stat()
	if e != nil || !webdavNativeCustody(lock, false) {
		return deny()
	}
	stateInfo, e := src.Lstat("state.json")
	if e != nil || !stateInfo.Mode().IsRegular() {
		return deny()
	}
	rootInfo, e := src.Stat(".")
	if e != nil {
		return deny()
	}
	marker, e := localRead(src, "state.json.identity-required", 128)
	if e != nil || !bytes.Equal(marker, []byte(identityMarker)) {
		return deny()
	}
	defer clear(marker)
	raw, e := localRead(src, "state.json", stateMaxBytes)
	if e != nil || len(raw) == 0 {
		return deny()
	}
	defer clear(raw)
	pin := sha256.Sum256(raw)
	s, e := localDecodeState(raw)
	if e != nil || s.Identity == nil || s.WriteBlocked || validateWebDAVState(s) != nil {
		return deny()
	}
	guard, ok := s.WebDAVResources[resource]
	if !ok || guard.Phase != "ready" || guard.IdentityEpoch != s.Identity.Epoch() {
		return deny()
	}
	completed := false
	for _, j := range s.Jobs {
		if j.ID == guard.JobID && j.Operation == webdavInitializeOperation && j.Status == "succeeded" && j.Code == "" &&
			j.PlanID == guard.PlanID && j.Actor == guard.OwnerID && validWebDAVInitializer(j) {
			completed = true
			break
		}
	}
	if !completed {
		return deny()
	}
	subjects := make([]string, 0, len(guard.Subjects))
	for _, person := range guard.Subjects {
		if person.ReadOnlyFor == "" {
			subjects = append(subjects, person.SubjectID)
		}
	}
	live := func() error {
		if ctx.Err() != nil {
			return fail("webdav_recovery_unavailable")
		}
		actualRoot, err := os.Lstat(source)
		l, le := src.Lstat("state.json.lock")
		p, pe := src.Lstat("state.json")
		_, pending := src.Lstat("state.json.identity-pending")
		if err != nil || le != nil || pe != nil || !os.IsNotExist(pending) ||
			!os.SameFile(actualRoot, rootInfo) || !os.SameFile(l, lockInfo) || l.Mode() != 0600 ||
			!os.SameFile(p, stateInfo) || p.Mode() != 0600 || p.Size() != stateInfo.Size() || !p.ModTime().Equal(stateInfo.ModTime()) {
			return fail("webdav_recovery_unavailable")
		}
		return nil
	}
	verifySource := func() error {
		current, e := localRead(src, "state.json", stateMaxBytes)
		defer clear(current)
		if e != nil || sha256.Sum256(current) != pin {
			return fail("webdav_recovery_unavailable")
		}
		return nil
	}
	verifyTarget := func() error {
		return verifyNativeWebDAVRecoveryTarget(output, dest, outputInfo)
	}
	result, e := webdavservice.RecoverCommittedCopy(ctx, src, dest, resource, guard.Limits, subjects, webdavNativeCustody,
		hex.EncodeToString(pin[:]), expected, live, verifySource, verifyTarget)
	switch {
	case errors.Is(e, webdavservice.ErrRecoveryCopyStaged):
		return webdavservice.CommittedCopyReview{}, fmt.Errorf("webdav_recovery_staged: %w", e)
	case errors.Is(e, webdavservice.ErrRecoveryCopyPublishUncertain):
		return webdavservice.CommittedCopyReview{}, fmt.Errorf("webdav_recovery_publish_uncertain: %w", e)
	case e != nil:
		return deny()
	}
	return result, nil
}

func verifyNativeWebDAVRecoveryTarget(output string, dest *os.Root, outputInfo os.FileInfo) error {
	actual, e := os.Lstat(output)
	if e != nil || dest == nil || outputInfo == nil || actual.Mode() != os.ModeDir|0700 || !os.SameFile(actual, outputInfo) {
		return fail("webdav_recovery_unavailable")
	}
	dir, e := dest.Open(".")
	if e != nil {
		return fail("webdav_recovery_unavailable")
	}
	defer dir.Close()
	if !webdavNativeCustody(dir, true) {
		return fail("webdav_recovery_unavailable")
	}
	return nil
}
