package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSMBLocalSnapshotRequiresDistinctCustodyAndExactCredentials(t *testing.T) {
	base := t.TempDir()
	for _, dir := range []string{"source", "credentials"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(base, "source", "witness.bin")
	auth := filepath.Join(base, "credentials", "credentials.json")
	payload := []byte{0, 255, 128, 1}
	if e := os.WriteFile(source, payload, 0600); e != nil {
		t.Fatal(e)
	}
	pw := strings.Repeat("09ab", 12)
	valid := `{"username":"fixture-user","password":"` + pw + `"}`
	writeAuth := func(raw string) {
		t.Helper()
		if e := os.WriteFile(auth, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
	}
	writeAuth(valid)
	n, b, u, pass, e := ReadSMBLocalSnapshot(source, auth)
	if e != nil || n != "witness.bin" || !bytes.Equal(b, payload) || u != "fixture-user" || pass != pw {
		t.Fatal("exact private snapshot not read")
	}
	bad := func(a, b string) {
		t.Helper()
		_, data, user, secret, e := ReadSMBLocalSnapshot(a, b)
		if e == nil || data != nil || user != "" || secret != "" {
			t.Fatal("invalid snapshot input accepted")
		}
	}
	link := filepath.Join(base, "source", "link.bin")
	if e := os.Symlink(source, link); e != nil {
		t.Fatal(e)
	}
	bad(link, auth)
	bad(source, source)
	if e := os.Chmod(source, 0644); e != nil {
		t.Fatal(e)
	}
	bad(source, auth)
	if e := os.Chmod(source, 0600); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{`{}`, `{"username":"root","password":"` + pw + `"}`, `{"username":"fixture-user","password":"short"}`, strings.Replace(valid, `"password"`, `"Password"`, 1), valid[:len(valid)-1] + `,"username":"alternate"}`} {
		writeAuth(raw)
		bad(source, auth)
	}
}

func TestSMBDirectorySnapshotRejectsLinksCredentialsAndCaseCollision(t *testing.T) {
	base := t.TempDir()
	root, private := filepath.Join(base, "data"), filepath.Join(base, "secrets")
	for _, dir := range []string{root, private, filepath.Join(root, "nested")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cred := filepath.Join(private, "smb.json")
	if e := os.WriteFile(cred, []byte(`{"username":"fixture-user","password":"01230123012301230123012301230123"}`), 0600); e != nil {
		t.Fatal(e)
	}
	bad := func(path string) {
		t.Helper()
		if _, _, _, e := ReadSMBDirectorySnapshot(root, path); e == nil {
			t.Fatal("unsafe directory accepted")
		}
	}
	main := filepath.Join(root, "witness.bin")
	nested := filepath.Join(root, "nested", "second.bin")
	for _, path := range []string{main, nested} {
		if err := os.WriteFile(path, []byte("exact payload"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, who, pw, e := ReadSMBDirectorySnapshot(root, cred)
	if e != nil || len(entries) != 3 || who != "fixture-user" || pw == "" {
		t.Fatal("directory snapshot unavailable", e)
	}
	dup := filepath.Join(root, "WITNESS.bin")
	if e := os.WriteFile(dup, nil, 0600); e != nil {
		t.Fatal(e)
	}
	bad(cred)
	if e := os.Remove(dup); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(root, "escape")
	if e := os.Symlink(cred, link); e != nil {
		t.Fatal(e)
	}
	bad(cred)
	if e := os.Remove(link); e != nil {
		t.Fatal(e)
	}
	inner := filepath.Join(root, "smb.json")
	if raw, e := os.ReadFile(cred); e != nil {
		t.Fatal(e)
	} else if e = os.WriteFile(inner, raw, 0600); e != nil {
		t.Fatal(e)
	}
	bad(inner)
}

func TestSMBDirectoryEntryNameCompatibility(t *testing.T) {
	for _, name := range []string{"Team Docs", "季度 报告.bin", "使用说明.md", "㐀字", "a.B_c-1", "Résumé.txt", "Re\u0301sume\u0301.txt", strings.Repeat("中", 64)} {
		if _, ok := canonicalSMBDirectoryName(name); !ok {
			t.Errorf("safe SMB entry rejected: %q", name)
		}
	}
	for _, name := range []string{"", " .txt", ".", "..", "a ", "a.", "CON", "CoN.txt", "CON .txt", "AUX.TXT", "LPT9.txt", "中/外", `中\外`, "中:流", "中*文", "中?文", "中\u202e文", "中\u3000文", "中\t文", "中🙂", "a\u0340", "a\u0301\u0301", "Key.txt", "Šir.txt", "Straße.txt", "a\xff", "中豈", strings.Repeat("中", 65)} {
		if _, ok := canonicalSMBDirectoryName(name); ok {
			t.Errorf("unsafe SMB entry accepted: %q", name)
		}
	}
}

func TestSMBDirectoryFinderMetadataIsExcludedButNotFollowed(t *testing.T) {
	base := t.TempDir()
	root, private := filepath.Join(base, "share"), filepath.Join(base, "secrets")
	for _, dir := range []string{root, private} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	credential := filepath.Join(private, "smb.json")
	visible := filepath.Join(root, "使用说明.bin")
	metadata := filepath.Join(root, ".DS_Store")
	for filename, data := range map[string]string{
		credential: `{"username":"fixture-user","password":"01230123012301230123012301230123"}`,
		visible:    "owned visible bytes",
	} {
		if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(metadata, []byte("opaque metadata"), 0644); err != nil {
		t.Fatal(err)
	}
	entries, _, _, err := ReadSMBDirectorySnapshot(root, credential)
	if err != nil || len(entries) != 1 || entries[0].Path != "/使用说明.bin" ||
		string(entries[0].Data) != "owned visible bytes" {
		t.Fatalf("wanted one visible entry with exact bytes; error=%v", err)
	}
	cases := map[string]func() error{
		"symbolic-link": func() error { return os.Symlink(credential, metadata) },
		"hard-link":     func() error { return os.Link(visible, metadata) },
		"directory":     func() error { return os.Mkdir(metadata, 0700) },
	}
	for name, add := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.Remove(metadata); err != nil {
				t.Fatal(err)
			}
			if err := add(); err != nil {
				t.Fatal(err)
			}
			result, user, pw, err := ReadSMBDirectorySnapshot(root, credential)
			if err == nil || result != nil || user != "" || pw != "" {
				t.Fatal("unsafe metadata entry admitted")
			}
		})
	}
}

func TestSMBDirectoryFinderMetadataCountsTowardScanLimit(t *testing.T) {
	base := t.TempDir()
	root, secretDir := filepath.Join(base, "share"), filepath.Join(base, "secrets")
	for _, dir := range []string{root, secretDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cred := filepath.Join(secretDir, "smb.json")
	if err := os.WriteFile(cred, []byte(`{"username":"fixture-user","password":"01230123012301230123012301230123"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < smbDirectoryMaxEntries-1; i++ {
		if err := os.WriteFile(filepath.Join(root, strconv.Itoa(i)+".txt"), []byte("owned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, ".DS_Store"), []byte("owned opaque metadata"), 0644); err != nil {
		t.Fatal(err)
	}
	entries, _, _, err := ReadSMBDirectorySnapshot(root, cred)
	if err != nil || len(entries) != smbDirectoryMaxEntries-1 {
		t.Fatalf("wanted capped visible inventory; got count=%d err=%v", len(entries), err)
	}
	if err := os.WriteFile(filepath.Join(root, "more.txt"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = ReadSMBDirectorySnapshot(root, cred); err == nil {
		t.Fatal("omitting metadata relaxed overall scan cap")
	}
}

func TestSMBDirectoryNormalizesLatinAccentsWithoutAliasingFiles(t *testing.T) {
	base := t.TempDir()
	root, private := filepath.Join(base, "share"), filepath.Join(base, "secrets")
	rawDir := "E\u0301quipe privée"
	for _, dir := range []string{root, private, filepath.Join(root, rawDir)} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cred := filepath.Join(private, "smb.json")
	dir := filepath.Join(root, rawDir)
	for filename, data := range map[string]string{
		cred: `{"username":"fixture-user","password":"01230123012301230123012301230123"}`,
		filepath.Join(dir, "Re\u0301sume\u0301.bin"): "exact payload",
	} {
		if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, _, _, err := ReadSMBDirectorySnapshot(root, cred)
	if err != nil || len(got) != 2 || got[0].Path != "/Équipe privée" || !got[0].Directory ||
		got[1].Path != "/Équipe privée/Résumé.bin" || string(got[1].Data) != "exact payload" {
		t.Fatalf("snapshot did not preserve bytes under canonical SMB paths: %v", err)
	}
	for _, name := range []string{"Résumé.bin", "RÉSUMÉ.BIN"} {
		collision := filepath.Join(dir, name)
		if err := os.WriteFile(collision, []byte("not the original"), 0600); err != nil {
			t.Fatal(err)
		}
		if got, who, secret, err := ReadSMBDirectorySnapshot(root, cred); err == nil || got != nil || who != "" || secret != "" {
			t.Fatalf("accepted canonically equivalent sibling %q", name)
		}
		if err := os.Remove(collision); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSMBDirectoryLookupKey(t *testing.T) {
	want := "/ÉQUIPE PRIVÉE/RÉSUMÉ.BIN"
	for _, name := range []string{"/E\u0301quipe privée/Résumé.bin", "/Équipe PRIVÉE/Re\u0301sume\u0301.BIN"} {
		if got := SMBDirectoryLookupKey(name); got != want {
			t.Fatalf("lookup key for %q = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"/Key.txt", "/Équipe//read.bin", "/../read.bin", "/./read.bin",
		"/Résumé.bin ", "/Résumé.bin/", "/E\u0301quipe/CON.txt", "/Drôle:stream", "Résumé.bin"} {
		if got := SMBDirectoryLookupKey(name); got != "" {
			t.Errorf("unsafe lookup key for %q = %q", name, got)
		}
	}
}
