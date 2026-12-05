//go:build linux || darwin

package cloudstorage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReference115AttemptJournalRetainsIdentityAndRejectsReplay(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "journal")
	const profile = "stable-approved-fixture"
	identity := strings.Repeat("a", 64)
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	marker := filepath.Join(dir, "115-journal.identity")
	if e := os.WriteFile(marker, []byte(identity+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	fingerprint, e := Reference115JournalFingerprint(dir)
	if e != nil {
		t.Fatal(e)
	}
	j, e := openReference115Journal(dir, identity, profile, fingerprint)
	if e != nil {
		t.Fatal(e)
	}
	a, e := newReference115Attempt("Folder", "Already.txt", []byte("exact desired bytes"))
	if e != nil {
		t.Fatal(e)
	}
	if e = j.reserve(a); e != nil {
		t.Fatal(e)
	}
	j.(*reference115FileJournal).anchor.root.Close()
	restarted, e := openReference115Journal(dir, identity, profile, fingerprint)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.(*reference115FileJournal).anchor.root.Close()
	c, e := newReference115Attempt("Folder", "ALREADY.txt", []byte("different bytes"))
	if e != nil {
		t.Fatal(e)
	}
	if e = restarted.reserve(c); !errors.Is(e, Err115AttemptReserved) {
		t.Fatal("attempt was replayable", e)
	}
	x, e := restarted.find("Folder", "already.txt")
	if e != nil || x != a {
		t.Fatal("identity lost after cold re-open", x, e)
	}
	if _, e = restarted.find("OtherFolder", a.Name); e == nil {
		t.Fatal("cross-folder reconciliation")
	}
	if e = os.Rename(dir, dir+".prior"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(marker, []byte(identity+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if copied, e := Reference115JournalFingerprint(dir); e != nil || copied == fingerprint {
		t.Fatal("copy reused trusted filesystem identity", e)
	}
	if _, e = openReference115Journal(dir, identity, profile, fingerprint); !errors.Is(e, Err115AttemptReserved) {
		t.Fatal("copied marker opened write journal", e)
	}
	if restarted.current() || !errors.Is(restarted.reserve(c), Err115AttemptReserved) {
		t.Fatal("running reference accepted journal substitution")
	}
	if e = os.RemoveAll(dir); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(dir+".prior", dir); e != nil {
		t.Fatal(e)
	}
	if got, e := restarted.find(a.Folder, a.Name); e != nil || got != a {
		t.Fatal("original reservation was not intact", e)
	}
	if e = os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	if _, e = openReference115Journal(dir, identity, profile, fingerprint); e == nil {
		t.Fatal("startup auto-adopted a missing journal root")
	}
	if _, e = restarted.find("Folder", a.Name); e == nil {
		t.Fatal("lost marker yielded trusted attempt")
	}
}
