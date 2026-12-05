package webdavservice

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func validatorFixture(t *testing.T, data string, budget, fileMax int64) (*checkedFS, os.FileInfo) {
	t.Helper()
	svc, _, _, _ := fixture(t)
	tx, e := svc.cfg.Resources.Begin(context.Background(), "alice", true)
	if e != nil {
		t.Fatal(e)
	}
	f, e := tx.FileSystem().OpenFile(context.Background(), "/file", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write([]byte(data)); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	tx, e = svc.cfg.Resources.Begin(context.Background(), "alice", false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { tx.Rollback() })
	checked := &checkedFS{FileSystem: tx.FileSystem(), ctx: context.Background(), access: testAccess{"alice"}, validator: &validatorBudget{remaining: budget, fileMax: fileMax}}
	info, e := checked.Stat(context.Background(), "/file")
	if e != nil {
		t.Fatal(e)
	}
	return checked, info
}
func TestStrongValidatorBudgetAndIndependentDescriptorOffset(t *testing.T) {
	checked, info := validatorFixture(t, "abcdef", 6, 6)
	file, e := checked.OpenFile(context.Background(), "/file", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	if _, e = file.Seek(3, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	tag, e := resourceETag(context.Background(), info)
	if e != nil || !strings.HasPrefix(tag, "\"sha256-") {
		t.Fatal(tag, e)
	}
	remaining, e := io.ReadAll(file)
	if e != nil || string(remaining) != "def" {
		t.Fatal("validator moved existing descriptor offset", string(remaining), e)
	}
	if checked.validator.remaining != 0 {
		t.Fatal("hash budget not charged", checked.validator.remaining)
	}
	if _, e = resourceETag(context.Background(), info); !errors.Is(e, ErrCapacity) {
		t.Fatal("request budget exceeded or silently cached", e)
	}
}

type validatorSizeInfo struct {
	os.FileInfo
	size int64
}

func (v validatorSizeInfo) Size() int64 { return v.size }
func TestStrongValidatorFileHardCapAndCancelledContext(t *testing.T) {
	checked, info := validatorFixture(t, "abcdef", 100, 5)
	if _, e := resourceETag(context.Background(), info); !errors.Is(e, ErrCapacity) {
		t.Fatal("admitted file bound ignored", e)
	}
	if checked.validator.remaining != 100 {
		t.Fatal("oversized validator read bytes")
	}
	checked.validator.fileMax = 1 << 30
	huge := &validatorInfo{FileInfo: validatorSizeInfo{info, 1<<30 + 1}, fs: checked, name: "/file"}
	if _, e := resourceETag(context.Background(), huge); !errors.Is(e, ErrCapacity) {
		t.Fatal("1GiB cap ignored", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := resourceETag(ctx, info); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled validator proceeded", e)
	}
	if checked.validator.remaining != 100 {
		t.Fatal("rejected/cancelled validator consumed IO budget")
	}
}

type invalidValidatorLimits struct{ Resources }

func (invalidValidatorLimits) Limits() Limits { return Limits{} }
func TestStrongValidatorRequiresAdmittedResourceBounds(t *testing.T) {
	svc, _, _, _ := fixture(t)
	cfg := svc.cfg
	cfg.Resources = invalidValidatorLimits{cfg.Resources}
	if created, e := New(cfg); e == nil || created != nil {
		if created != nil {
			created.Close(context.Background())
		}
		t.Fatal("unbounded resource provider installed", e)
	}
}
