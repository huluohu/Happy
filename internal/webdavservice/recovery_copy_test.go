//go:build linux

package webdavservice

import (
	"io"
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
		return RecoverCommittedCopy(ctx, src, target, service, limits, []string{user}, privateDescriptor, "fixture-state", want, check)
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
	if _, e = RecoverCommittedCopy(ctx, src, dst, service, limits, []string{"different-epoch"}, privateDescriptor, "fixture-state", plan.Digest, check); e == nil {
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
