//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestGoogleCreateJournalKeepsReservedIdentityAcrossReopen(t *testing.T) {
	root := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	a, err := openGoogleCreateJournal(root)
	if err != nil {
		t.Fatal(err)
	}
	x := sha256.Sum256([]byte("immutable"))
	p := googleCreateAttempt{"generated", "parent", "备份.txt", hex.EncodeToString(x[:]), 9}
	contenders := make(chan error, 2)
	var g sync.WaitGroup
	for range 2 {
		g.Go(func() { contenders <- a.reserveGoogle("app-one", p) })
	}
	g.Wait()
	if e, f := <-contenders, <-contenders; (e == nil) == (f == nil) {
		t.Fatal("only one reservation must succeed", e, f)
	}
	if err := a.(*googleFileJournal).root.Close(); err != nil {
		t.Fatal(err)
	}
	b, e := openGoogleCreateJournal(root)
	if e != nil {
		t.Fatal(e)
	}
	defer b.(*googleFileJournal).root.Close()
	if got, e := b.findGoogle("app-one", "parent", p.Name); e != nil || got != p {
		t.Fatal("reopen lost identity", got, e)
	}
	retry := p
	retry.ID = "newID"
	retry.Name = "备份.TXT"
	if e := b.reserveGoogle("app-one", retry); e == nil {
		t.Fatal("name alias bypassed durable reservation")
	}
	if _, e = b.findGoogle("app-two", "parent", p.Name); e == nil {
		t.Fatal("other app saw private reservation")
	}
	if _, e = b.findGoogle("app-one", "otherParent", p.Name); e == nil {
		t.Fatal("other folder saw private reservation")
	}
	if err := os.Rename(root, root+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if _, e = b.findGoogle("app-one", "parent", p.Name); e == nil {
		t.Fatal("opened directory no longer visible at original path")
	}
}
