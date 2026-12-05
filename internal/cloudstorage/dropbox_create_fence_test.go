//go:build linux || darwin

package cloudstorage

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDropboxWriteFenceSurvivesReopenAndFoldsAliases(t *testing.T) {
	d := filepath.Join(t.TempDir(), "fence")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	d, e := filepath.EvalSymlinks(d)
	if e != nil {
		t.Fatal(e)
	}
	f, e := openDropboxCreateFence(d)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	r := dropboxAccountGrant{"read-token", "dbid:Same", "sameapp", dropboxScopes, now.Add(time.Hour)}
	w := dropboxAccountGrant{"write-token", "dbid:Same", "sameapp", dropboxWriteScope, now.Add(time.Hour)}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.reserve(r, w, "id:Scope", "RéSumé.TXT", []byte("approved bytes"), now) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected one durable attempt, got %d", wins.Load())
	}
	if e = f.root.Close(); e != nil {
		t.Fatal(e)
	}
	f, e = openDropboxCreateFence(d)
	if e != nil {
		t.Fatal(e)
	}
	defer f.root.Close()
	if e = f.reserve(r, w, "id:Scope", "re\u0301sume\u0301.txt", []byte("different"), now); e == nil {
		t.Fatal("equivalent unresolved destination reused after restart")
	}
	if e = f.reserve(r, w, "id:Other", "re\u0301sume\u0301.txt", []byte("different"), now); e != nil {
		t.Fatal("distinct selected folder unexpectedly refused", e)
	}
	list, e := os.ReadDir(d)
	if e != nil || len(list) != 2 {
		t.Fatal("incorrect marker count", e)
	}
	for _, entry := range list {
		info, e := entry.Info()
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal("marker has unsafe mode", e)
		}
	}
	if e = os.Chmod(d, 0755); e != nil {
		t.Fatal(e)
	}
	if f2, e := openDropboxCreateFence(d); e == nil {
		f2.root.Close()
		t.Fatal("accepted non-private journal")
	}
}
