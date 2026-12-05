package core

import (
	"fmt"
	"happy.local/happy/internal/onedrive"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOneDriveLocalProfileOutsideData(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	private := filepath.Join(root, "private")
	for _, dir := range []string{data, private} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	spec := `{"version":1,"clientId":"personal-app","clientSecret":"local-fixture","driveId":"drive","folderId":"folder","downloadOrigin":"https://one.files.1drv.com"}`
	name := filepath.Join(private, "onedrive.json")
	if e := os.WriteFile(name, []byte(spec), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadOneDriveProfile(name, data, "https://manage.example.test:16666"); e != nil {
		t.Fatal(e)
	}
	nested := filepath.Join(data, "onedrive.json")
	if e := os.WriteFile(nested, []byte(spec), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadOneDriveProfile(nested, data, "https://manage.example.test:16666"); e == nil {
		t.Fatal("accepted a secret inside backups")
	}
	if e := os.WriteFile(name, []byte(strings.Replace(spec, "one.files.1drv.com", "other.example.test", 1)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadOneDriveProfile(name, data, "https://manage.example.test:16666"); e == nil {
		t.Fatal("accepted an unapproved provider suffix")
	}
}

func TestOneDriveCreateProfileRequiresIndependentRegistrationAndExternalJournal(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	private := filepath.Join(root, "private")
	journal := filepath.Join(root, "journal")
	for _, d := range []string{data, private, journal} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	origin := "https://manage.example.test:16666"
	read := filepath.Join(private, "read.json")
	if e := os.WriteFile(read, []byte(`{"version":1,"clientId":"personal-read","clientSecret":"fixture-secret-read","driveId":"drive","folderId":"folder","downloadOrigin":"https://one.files.1drv.com"}`), 0600); e != nil {
		t.Fatal(e)
	}
	base, e := LoadOneDriveProfile(read, data, origin)
	if e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(private, "write.json")
	render := func(id, dir, host string) {
		s := fmt.Sprintf(`{"version":1,"writeClientId":%q,"writeClientSecret":"independent-write-secret","uploadOrigin":%q,"journalDirectory":%q}`, id, host, dir)
		if e := os.WriteFile(name, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, bad := range []struct{ app, dir, host string }{
		{"personal-read", journal, "https://server.up.1drv.com"},
		{"personal-write", data, "https://server.up.1drv.com"},
		{"personal-write", journal, "https://arbitrary.example.test"},
	} {
		render(bad.app, bad.dir, bad.host)
		if _, e := LoadOneDriveCreateProfile(base, name, data, origin); e == nil {
			t.Fatal("invalid write profile admitted")
		}
	}
	render("personal-write", journal, "https://server.up.1drv.com")
	if _, e := LoadOneDriveCreateProfile(base, name, data, origin); e != nil {
		t.Fatal(e)
	}
}

func TestOneDrivePairAnchorTrustedOutsideOrdinaryBackup(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("private journal platform")
	}
	base, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	data, private, journal, cloned := filepath.Join(base, "data"), filepath.Join(base, "private"), filepath.Join(base, "original"), filepath.Join(base, "cloned")
	for _, p := range []string{data, private, journal, cloned} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	const origin = "https://manage.example.test:16666"
	read := filepath.Join(private, "read.json")
	if e := os.WriteFile(read, []byte(`{"version":1,"clientId":"personal-read","clientSecret":"fixture-secret-read","driveId":"drive","folderId":"folder","downloadOrigin":"https://one.files.1drv.com"}`), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := LoadOneDriveProfile(read, data, origin)
	if e != nil {
		t.Fatal(e)
	}
	profile := filepath.Join(private, "write.json")
	pin, e := onedrive.ScheduledPairJournalFingerprint(journal, true)
	if e != nil {
		t.Fatal(e)
	}
	marker, e := os.ReadFile(filepath.Join(journal, "onedrive-pair.identity"))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(cloned, "onedrive-pair.identity"), marker, 0600); e != nil {
		t.Fatal(e)
	}
	load := func(p, value string) (*onedrive.UploadWorkflow, error) {
		raw := fmt.Sprintf(`{"version":1,"writeClientId":"personal-write","writeClientSecret":"independent-write-secret","uploadOrigin":"https://server.up.1drv.com","journalDirectory":%q,"pairJournalFingerprint":%q}`, p, value)
		if e := os.WriteFile(profile, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		return LoadOneDriveCreateProfile(r, profile, data, origin)
	}
	if w, e := load(journal, pin); e != nil || !w.Status("owner", "session").PairAvailable {
		t.Fatal("original externally anchored local profile refused", e)
	}
	if w, e := load(cloned, pin); e != nil || w.Status("owner", "session").PairAvailable {
		t.Fatal("restore did not keep writes gated while loading", e)
	}
	if _, e := load(journal, "not-a-real-fingerprint"); e == nil {
		t.Fatal("invalid fingerprint silently downgraded to manual")
	}
}
