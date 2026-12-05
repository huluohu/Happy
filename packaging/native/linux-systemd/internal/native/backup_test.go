package native

import (
	"io/fs"
	"path/filepath"
	"testing"
)

func stoppedSnapshot() HostSnapshot {
	return HostSnapshot{StoppedVerified: true, CgroupEmpty: true, ProductProcessAbsent: true, Unit: UnitSnapshot{ActiveState: "inactive", SubState: "dead", MainPID: 0, Job: ""}}
}
func TestColdBackupRequiresCompleteStoppedCustody(t *testing.T) {
	if err := requireStopped(true, true, stoppedSnapshot()); err != nil {
		t.Fatal(err)
	}
	for _, locks := range [][2]bool{{false, true}, {true, false}, {false, false}} {
		if requireStopped(locks[0], locks[1], stoppedSnapshot()) == nil {
			t.Fatal("missing lock accepted")
		}
	}
	for _, edit := range []func(*HostSnapshot){func(s *HostSnapshot) { s.CgroupEmpty = false }, func(s *HostSnapshot) { s.StoppedVerified = false }, func(s *HostSnapshot) { s.ProductProcessAbsent = false }, func(s *HostSnapshot) { s.Unit.MainPID = 123 }, func(s *HostSnapshot) { s.Unit.Job = "4" }, func(s *HostSnapshot) { s.Unit.ActiveState = "active" }} {
		s := stoppedSnapshot()
		edit(&s)
		if requireStopped(true, true, s) == nil {
			t.Fatal("live/unknown host accepted")
		}
	}
}
func TestBackupBounds(t *testing.T) {
	if err := backupBudget(16<<30, 100000, 32, 2<<30, (18<<30)+(64<<20)); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		b int64
		n uint64
		d int
		c int64
		a uint64
	}{{(16 << 30) + 1, 1, 1, 0, 1 << 40}, {0, 100001, 1, 0, 1 << 40}, {0, 1, 33, 0, 1 << 40}, {16 << 30, 100000, 32, 2 << 30, (18 << 30) + (64 << 20) - 1}, {-1, 1, 1, 0, 1 << 40}, {0, 0, 0, -1, 1 << 40}} {
		if backupBudget(x.b, x.n, x.d, x.c, x.a) == nil {
			t.Fatal("invalid budget accepted")
		}
	}
}

func TestBackupReceiptCountsCompleteStoredTree(t *testing.T) {
	c, f, inv := backupFixture(t)
	r, e := c.Backup("tx-count", inv)
	if e != nil {
		t.Fatal(e)
	}
	root, e := f.resolve("/var/lib/happy-native/backups/tx-count")
	if e != nil {
		t.Fatal(e)
	}
	var count uint64
	var bytes int64
	if e = filepath.WalkDir(root, func(_ string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		count++
		if !d.IsDir() {
			info, e := d.Info()
			if e != nil {
				return e
			}
			bytes += info.Size()
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if count != r.EntryCount || bytes != r.Bytes {
		t.Fatalf("receipt %d/%d, tree %d/%d", r.EntryCount, r.Bytes, count, bytes)
	}
}
