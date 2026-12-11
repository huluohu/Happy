//go:build linux

package webdavservice

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommittedCopyPreservesOnlyReviewedContentsAfterInterruption(t *testing.T) {
	ctx := t.Context()
	owned := func() string {
		d, e := os.MkdirTemp(".", "webdav-recovery-")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		return d
	}
	dir := owned()
	out := owned()
	for _, p := range []string{dir, out} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	src, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	dst, e := os.OpenRoot(out)
	if e != nil {
		t.Fatal(e)
	}
	defer dst.Close()
	const service = "fixture-recovery"
	const user = "approved-fixture-user"
	r, e := CreatePrivate(src, service, Limits{})
	if e != nil {
		t.Fatal(e)
	}
	tx, e := r.Begin(ctx, user, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.FileSystem().Mkdir(ctx, "/资料", 0700); e != nil {
		t.Fatal(e)
	}
	f, e := tx.FileSystem().OpenFile(ctx, "/资料/内容 Q4.txt", os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	const content = "exact committed data"
	if _, e = io.WriteString(f, content); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	limits := r.Limits()
	m := r.manifest
	r.Close()
	dirName := privateName(service)
	orphan := filepath.Join(dir, dirName, "g-"+strings.Repeat("f", 32))
	if e = os.Mkdir(orphan, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(orphan, "uncommitted"), []byte("not copied"), 0600); e != nil {
		t.Fatal(e)
	}
	if r, e = OpenPrivate(src, service); e == nil {
		r.Close()
		t.Fatal("ordinary startup ignored unexplained files")
	}
	check := func() error { return nil }
	do := func(target *os.Root, want string) (CommittedCopyReview, error) {
		return RecoverCommittedCopy(ctx, src, target, service, limits, []string{user}, privateDescriptor, "fixture-state", want, check, check, check)
	}
	plan, e := do(nil, "")
	if e != nil || len(plan.Digest) != 64 || plan.Skipped != 1 || plan.Entries != 2 || plan.Bytes != int64(len(content)) {
		t.Fatalf("preview: %+v %v", plan, e)
	}
	unknown := filepath.Join(dir, dirName, "unexpected")
	if e = os.WriteFile(unknown, []byte("unknown"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = do(nil, ""); e == nil {
		t.Fatal("unknown top-level evidence was silently ignored")
	}
	if e = os.Remove(unknown); e != nil {
		t.Fatal(e)
	}
	if _, e = do(dst, strings.Repeat("0", 64)); e == nil {
		t.Fatal("unexpected approval applied")
	}
	if _, e = dst.Stat(dirName); !os.IsNotExist(e) {
		t.Fatal("denied recovery wrote")
	}
	if _, e = RecoverCommittedCopy(ctx, src, dst, service, limits, []string{"different-epoch"}, privateDescriptor, "fixture-state", plan.Digest, check, check, check); e == nil {
		t.Fatal("different subject adopted")
	}
	originalStamp := time.Unix(1720000000, 123000000)
	for _, gen := range m.Scopes {
		filePath := filepath.Join(dir, dirName, gen, "data", "资料", "内容 Q4.txt")
		if e = os.WriteFile(filePath, []byte("different content"), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Chtimes(filePath, originalStamp, originalStamp); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = do(dst, plan.Digest); e == nil {
		t.Fatal("stale committed bytes accepted")
	}
	plan, e = do(nil, "")
	if e != nil {
		t.Fatal(e)
	}
	interruptedDir := owned()
	interrupted, e := os.OpenRoot(interruptedDir)
	if e != nil {
		t.Fatal(e)
	}
	defer interrupted.Close()
	lateCheck := func() error {
		return fs.WalkDir(interrupted.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Name() == "manifest.json" {
				return errors.New("approval invalidated before destination readback")
			}
			return err
		})
	}
	if _, e = RecoverCommittedCopy(ctx, src, interrupted, service, limits, []string{user}, privateDescriptor,
		"fixture-state", plan.Digest, lateCheck, check, check); !errors.Is(e, ErrRecoveryCopyStaged) {
		t.Fatalf("late failure did not report retained staging: %v", e)
	}
	if _, e := interrupted.Lstat(dirName); !os.IsNotExist(e) {
		t.Fatalf("failed recovery published canonical WebDAV data: %v", e)
	}
	if _, e := OpenPrivate(interrupted, service); e == nil {
		t.Fatal("ordinary WebDAV startup accepted interrupted destination")
	}
	occupied, e := os.OpenRoot(owned())
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	claimFinalName := func() error {
		// Simulate a cooperating caller acquiring the name after the initial
		// empty-directory check. Even an empty directory cannot be replaced.
		return occupied.Mkdir(dirName, 0700)
	}
	if _, e = RecoverCommittedCopy(ctx, src, occupied, service, limits, []string{user}, privateDescriptor,
		"fixture-state", plan.Digest, check, claimFinalName, check); e == nil {
		t.Fatal("late occupied target was replaced")
	}
	if _, e := occupied.Lstat(dirName + "/manifest.json"); !os.IsNotExist(e) {
		t.Fatalf("late occupied target was modified: %v", e)
	}
	changed, e := os.OpenRoot(owned())
	if e != nil {
		t.Fatal(e)
	}
	defer changed.Close()
	changeBinding := func() error {
		name := recoveryCopyStageName + "/" + dirName
		if e := changed.Rename(name, recoveryCopyStageName+"/reviewed"); e != nil {
			t.Fatal(e)
		}
		return changed.Mkdir(name, 0700)
	}
	if _, e = RecoverCommittedCopy(ctx, src, changed, service, limits, []string{user}, privateDescriptor,
		"fixture-state", plan.Digest, check, changeBinding, check); !errors.Is(e, ErrRecoveryCopyStaged) {
		t.Fatalf("changed staged binding was not refused: %v", e)
	}
	if _, e := changed.Lstat(dirName); !os.IsNotExist(e) {
		t.Fatalf("changed stage binding was published: %v", e)
	}
	if _, e := changed.Lstat(recoveryCopyStageName + "/reviewed/manifest.json"); e != nil {
		t.Fatalf("failed recovery did not preserve reviewed staging: %v", e)
	}
	uncertain, e := os.OpenRoot(owned())
	if e != nil {
		t.Fatal(e)
	}
	defer uncertain.Close()
	stopAfterPublish := func() error {
		if _, e := uncertain.Lstat(dirName); os.IsNotExist(e) {
			return nil
		}
		return errors.New("operator destination could not be confirmed after publication")
	}
	if _, e = RecoverCommittedCopy(ctx, src, uncertain, service, limits, []string{user}, privateDescriptor,
		"fixture-state", plan.Digest, check, check, stopAfterPublish); !errors.Is(e, ErrRecoveryCopyPublishUncertain) {
		t.Fatalf("post-publication failure did not report uncertainty: %v", e)
	}
	if r, e := OpenPrivate(uncertain, service); e != nil {
		t.Fatalf("uncertain publication data was removed: %v", e)
	} else {
		r.Close()
	}
	if report, e := do(dst, plan.Digest); e != nil || report != plan {
		t.Fatalf("restore: %+v %v", report, e)
	}
	if _, e = os.Stat(orphan); e != nil {
		t.Fatal("original evidence was altered", e)
	}
	if _, e = dst.Stat(dirName + "/" + "g-" + strings.Repeat("f", 32)); !os.IsNotExist(e) {
		t.Fatal("staged generation copied")
	}
	copied, e := OpenPrivate(dst, service)
	if e != nil {
		t.Fatal(e)
	}
	defer copied.Close()
	rt, e := copied.Begin(ctx, user, false)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Rollback()
	file, e := rt.FileSystem().OpenFile(ctx, "/资料/内容 Q4.txt", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil || !info.ModTime().Equal(originalStamp) {
		t.Fatalf("last-modified changed on recovery: %v %v", info, e)
	}
	raw, e := io.ReadAll(file)
	if e != nil || string(raw) != "different content" {
		t.Fatalf("copied bytes differ: %q %v", raw, e)
	}
	if _, e = do(dst, plan.Digest); e == nil {
		t.Fatal("occupied destination accepted")
	}
}
