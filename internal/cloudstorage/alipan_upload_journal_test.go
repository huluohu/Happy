//go:build linux || darwin

package cloudstorage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAlipanOwnedJournalRejectsReplayAndUnknownIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained")
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	identity := strings.Repeat("a4", 32)
	marker := filepath.Join(path, "alipan-journal.identity")
	if _, e := openAlipanOwnedJournal(path, identity, "app-fixture"); e == nil {
		t.Fatal("adopted a directory without its marker")
	}
	if e := os.WriteFile(marker, []byte(identity+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	fp, e := AlipanOwnedJournalFingerprint(path)
	if e != nil {
		t.Fatal(e)
	}
	open := func() func(alipanUploadIntent) error {
		t.Helper()
		reserve, e := openAlipanOwnedJournal(path, identity, "app-fixture", fp)
		if e != nil {
			t.Fatal(e)
		}
		return reserve.reserve
	}
	a := alipanUploadIntent{"drive-one", "fixed-folder", "Packed.bin", 4, strings.Repeat("aa", 32)}
	if e := open()(a); e != nil {
		t.Fatal(e)
	}
	a.Name, a.Size, a.Digest = "packed.bin", 7, strings.Repeat("bb", 32)
	if e := open()(a); e == nil {
		t.Fatal("reopened journal accepted case alias and changed bytes")
	}
	a.Drive = "drive-two"
	h := open()
	if e := h(a); e != nil {
		t.Fatal("drive identity not kept independent", e)
	}
	if e := os.Rename(path, path+"-older"); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(marker, []byte(identity+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := openAlipanOwnedJournal(path, identity, "app-fixture", fp); e == nil {
		t.Fatal("same marker copy enrolled as the original writer")
	}
	if _, e := openAlipanOwnedJournal(path, identity, "app-fixture", ""); e == nil {
		t.Fatal("empty explicit fingerprint admitted as writer")
	}
	a.Name = "different.bin"
	if e := h(a); e == nil {
		t.Fatal("directory replacement accepted despite original anchored handle")
	}
}

func TestAlipanCheckRequiresExactDurableBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("c2", 32)
	if err := os.WriteFile(filepath.Join(path, alipanJournalMarker), []byte(id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	open := func() alipanOwnedJournal {
		t.Helper()
		j, e := openAlipanOwnedJournal(path, id, "app-fixture")
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	const account = "operator"
	a := alipanUploadIntent{"drive", "folder", "Name.dat", 7, strings.Repeat("aa", 32)}
	j := open()
	p := alipanUploadBinding{"drive", "file", "upload"}
	if e := j.bind(a, account, p); e == nil {
		t.Fatal("binding admitted without an attempt")
	}
	if e := j.reserve(a); e != nil {
		t.Fatal(e)
	}
	if _, e := open().find(a.Drive, a.Parent, account, a.Name); e == nil {
		t.Fatal("accepted attempt without provider identity")
	}
	mutated := a
	mutated.Digest = strings.Repeat("bb", 32)
	if e := j.bind(mutated, account, p); e == nil {
		t.Fatal("bound different bytes than attempt")
	}
	if e := j.bind(a, account, p); e != nil {
		t.Fatal(e)
	}
	if e := j.bind(a, account, alipanUploadBinding{"drive", "file-substitute", "upload"}); e == nil {
		t.Fatal("original binding replaced")
	}
	verifier := open()
	got, e := verifier.find(a.Drive, a.Parent, account, a.Name)
	if e != nil || got.Intent != a || got.Bound != p || got.Account != account {
		t.Fatal("fresh journal could not read exact scope", e)
	}
	for _, different := range [][4]string{
		{"other-drive", a.Parent, account, a.Name}, {a.Drive, "other-folder", account, a.Name},
		{a.Drive, a.Parent, "other-owner", a.Name}, {a.Drive, a.Parent, account, "name.dat"},
	} {
		if _, e := verifier.find(different[0], different[1], different[2], different[3]); e == nil {
			t.Fatal("accepted changed binding", different)
		}
	}
}
