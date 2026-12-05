//go:build linux || darwin

package onedrive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOneDrivePairJournalCopiedMarkerDoesNotEnroll(t *testing.T) {
	folder, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(folder, 0700); e != nil {
		t.Fatal(e)
	}
	pin, e := ScheduledPairJournalFingerprint(folder, true)
	if e != nil {
		t.Fatal(e)
	}
	if again, e := ScheduledPairJournalFingerprint(folder, false); e != nil || again != pin {
		t.Fatal("original journal did not keep identity", e)
	}
	if _, e := ScheduledPairJournalFingerprint(folder, true); e == nil {
		t.Fatal("initialization replaced the existing marker")
	}
	w := &UploadWorkflow{journalPath: folder}
	if e := w.SetPairJournalAnchor(pin); e != nil || !w.pairJournalCurrent() {
		t.Fatal("failed to pin the original journal", e)
	}
	marker, e := os.ReadFile(filepath.Join(folder, pairJournalMarker))
	if e != nil {
		t.Fatal(e)
	}
	copy, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(copy, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(copy, pairJournalMarker), marker, 0600); e != nil {
		t.Fatal(e)
	}
	bad := &UploadWorkflow{journalPath: copy}
	if e := bad.SetPairJournalAnchor(pin); e != nil || bad.pairJournalCurrent() {
		t.Fatal("a copied marker restored authority")
	}
	if j, e := bad.openCheckedJournal(strings.Repeat("a", 64)); e == nil || j != nil {
		t.Fatal("copied journal was opened for a mutation")
	}
	if _, e := bad.Begin("owner", "session"); e != ErrUploadJournal {
		t.Fatal("copied profile proceeded to authorize an upload", e)
	}
	original, e := w.openCheckedJournal(strings.Repeat("a", 64))
	if e != nil {
		t.Fatal(e)
	}
	defer original.Close()
	if e := os.Rename(folder, folder+"-moved"); e != nil {
		t.Fatal(e)
	}
	defer os.Rename(folder+"-moved", folder)
	if original.checkAnchor() || w.pairJournalCurrent() {
		t.Fatal("moved directory retained write authority")
	}
}
