package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

func TestSMBScratchWriteAndHardLimits(t *testing.T) {
	store := newSMBScratch()
	if err := store.WriteFile("/Report.bin", nil, 0600); err != nil {
		t.Fatal(err)
	}
	handle, err := store.OpenFile("/report.BIN")
	if err != nil {
		t.Fatal(err)
	}
	writer, ok := handle.(filesystem.WritableFile)
	if !ok {
		t.Fatal("scratch writes must use bounded positional handles")
	}
	if n, err := writer.WriteAt([]byte{0, 255, 23}, 0); err != nil || n != 3 {
		t.Fatalf("initial write: %d %v", n, err)
	}
	if n, err := writer.WriteAt([]byte{54, 0}, 3); err != nil || n != 2 {
		t.Fatalf("append: %d %v", n, err)
	}
	expect := []byte{0, 255, 23, 54, 0}
	for _, p := range []string{"/../bad", "/nested/file", "/COM1.txt", "/AUX", "/tail.", "/x:fork", "/.DS_Store"} {
		if store.WriteFile(p, []byte("forbidden"), 0600) == nil {
			t.Fatalf("bad path admitted: %s", p)
		}
	}
	if _, err := writer.WriteAt([]byte{1}, 6); !errors.Is(err, os.ErrInvalid) {
		t.Fatal("sparse write admitted", err)
	}
	if _, err := writer.WriteAt(make([]byte, smbScratchFileLimit+1), 0); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("oversize write admitted", err)
	}
	if content, e := store.ReadFile("/REPORT.BIN"); e != nil || !bytes.Equal(content, expect) {
		t.Fatal("failed writes changed material", e, content)
	}
	if err := store.Rename("/Report.bin", "/moved.bin"); !errors.Is(err, os.ErrPermission) {
		t.Fatal("unexpected rename", err)
	}
	out := make([]byte, 8)
	if n, err := writer.ReadAt(out, 0); n != 5 || !errors.Is(err, io.EOF) || !bytes.Equal(out[:5], expect) {
		t.Fatal("incorrect offset read")
	}
	if err := store.DeleteFile("/Report.bin"); err != nil || writer.Sync() == nil {
		t.Fatal("scratch deletion or stale handle semantics incorrect", err)
	}
	if err := store.WriteFile("/report.bin", []byte{7}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteAt([]byte{9}, 0); err == nil {
		t.Fatal("old handle wrote to a recreated file")
	}
	if err := store.Close(); err != nil || writer.Sync() == nil {
		t.Fatal("closed scratch still accessible")
	}
	fresh := newSMBScratch()
	if rows, err := fresh.ListDir("/"); err != nil || len(rows) != 0 {
		t.Fatal("scratch persisted across construction", err)
	}
}

func TestSMBScratchAggregateBudgetAndEntryBudget(t *testing.T) {
	store := newSMBScratch()
	one := make([]byte, smbScratchFileLimit)
	for i := 0; i < smbScratchTotalLimit/smbScratchFileLimit; i++ {
		if err := store.WriteFile(fmt.Sprintf("/quota-%d", i), one, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.WriteFile("/over", []byte{1}, 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("aggregate budget not enforced", err)
	}
	if _, err := store.Stat("/over"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("denied file became visible", err)
	}
	if err := store.DeleteFile("/quota-0"); err != nil {
		t.Fatal(err)
	}
	for i := smbScratchTotalLimit/smbScratchFileLimit - 1; i < smbScratchEntries; i++ {
		if err := store.WriteFile(fmt.Sprintf("/small-%d", i), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.WriteFile("/entry-over", nil, 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("entry budget not enforced", err)
	}
}

func TestSMBScratchChineseSpaceNameAndAliasBoundaries(t *testing.T) {
	store := newSMBScratch()
	defer store.Close()
	const original = "/审计 Q4.txt"
	want := []byte{0, 255, 39}
	if err := store.WriteFile(original, want, 0600); err != nil {
		t.Fatal("Chinese/space file rejected", err)
	}
	if got, err := store.ReadFile("/审计 q4.TXT"); err != nil || !bytes.Equal(got, want) {
		t.Fatal("ASCII case lookup did not preserve bytes", err)
	}
	for _, name := range []string{"/ 审计.txt", "/审计.txt ", "/审计.", "/审计/Q4.txt",
		"/审计:Q4.txt", "/COM1 .txt", "/LPT0 .txt", "/NUL .", "/审计／Q4.txt", "/这是👋.txt",
		"/审计 Q4.txt", "/审计‮Q4.txt", "/审计́.txt"} {
		if err := store.WriteFile(name, nil, 0600); !errors.Is(err, os.ErrPermission) {
			t.Errorf("unsupported or ambiguous name admitted: %q (%v)", name, err)
		}
	}
	if entries, err := store.ListDir("/"); err != nil || len(entries) != 1 || entries[0].Name() != original[1:] {
		t.Fatal("directory did not preserve original spelling", err)
	}
}

type renameWitnessDisk struct {
	snapshot map[string][]byte
	fail     bool
	saves    int
}

func (d *renameWitnessDisk) Close() error { return nil }
func (d *renameWitnessDisk) Save(rows map[string][]byte) error {
	d.saves++
	if d.fail {
		return errors.New("owned fixture disk write not confirmed")
	}
	d.snapshot = make(map[string][]byte, len(rows))
	for name, data := range rows {
		d.snapshot[name] = bytes.Clone(data)
	}
	return nil
}

func TestSMBWorkbenchRenameCommitsExactFlatNamespaceWithoutOverwrite(t *testing.T) {
	store := newSMBScratch()
	defer store.Close()
	disk := &renameWitnessDisk{}
	store.disk = disk
	from, to := "/审计 Q4.bin", "/完结 Q4.bin"
	want := []byte{0, 255, 4, 3}
	if err := store.WriteFile(from, want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFile("/Keep.bin", []byte("original target"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Rename(from, to); !errors.Is(err, os.ErrPermission) {
		t.Fatal("default workbench allowed renaming", err)
	}
	store.allowWorkbenchRename()

	first, err := store.OpenFile(from)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := store.OpenFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Rename(from, to); !errors.Is(err, syscall.EBUSY) {
		t.Fatal("rename did not protect another open handle", err)
	}
	second.Close()
	second.Close()
	base := disk.saves
	for _, dest := range []string{"/../forbidden", "/nested/out.bin", "/CON.txt", "/tail ", "/Keep.BIN"} {
		if e := store.Rename(from, dest); e == nil || disk.saves != base {
			t.Fatal("invalid or colliding rename attempted disk write", dest, e)
		}
	}
	disk.fail = true
	if err := store.Rename(from, to); err == nil {
		t.Fatal("failed commit reported success")
	}
	if got, err := store.ReadFile(from); err != nil || !bytes.Equal(got, want) {
		t.Fatal("failed commit lost original")
	}
	if _, err := store.ReadFile(to); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed commit exposed replacement", err)
	}
	disk.fail = false
	if err := store.Rename(from, to); err != nil {
		t.Fatal("valid rename did not commit", err)
	}
	if _, err := store.ReadFile(from); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old name survived", err)
	}
	if got, err := store.ReadFile(to); err != nil || !bytes.Equal(got, want) {
		t.Fatal("content changed after rename", err)
	}
	if !bytes.Equal(disk.snapshot["完结 Q4.bin"], want) || string(disk.snapshot["Keep.bin"]) != "original target" || len(disk.snapshot) != 2 {
		t.Fatal("bad durable namespace")
	}
	buf := make([]byte, len(want))
	if n, e := first.ReadAt(buf, 0); n != len(want) || e != nil || !bytes.Equal(buf, want) {
		t.Fatal("rename changed the same open file", n, e)
	}
	if err := store.Rename(to, "/完结 q4.BIN"); err != nil {
		t.Fatal("case-only rename failed", err)
	}
	if !bytes.Equal(disk.snapshot["完结 q4.BIN"], want) || len(disk.snapshot) != 2 {
		t.Fatal("canonical display case not committed")
	}
}

func TestSMBWorkbenchRenameFlagRequiresExclusivePersistentMode(t *testing.T) {
	for _, args := range [][]string{
		{"--scratch=volatile", "--workbench-rename=on"},
		{"--workbench-review=/owned/audit", "--workbench-rename=on"},
		{"--directory=/owned/read-only", "--workbench-rename=on"},
		{"--scratch-store=/owned/work", "--workbench-rename=yes"},
		{"--scratch-store=/owned/work", "--workbench-rename=on", "--file=/owned/source.bin"},
		{"--scratch-store=/owned/work", "--workbench-rename=on", "--expect-sha256=" + strings.Repeat("a", 64)},
		{"--scratch-store=/owned/work", "--workbench-rename=on", "--workbench-rename=on"},
	} {
		args = append(args, "--credentials=/owned/fixture.json", "--port=14445")
		if err := runSMBLocal(t.Context(), args, io.Discard); err == nil || err.Error() != "smb_local_usage" {
			t.Fatalf("unexpected rename admission %q: %v", args, err)
		}
	}
}
