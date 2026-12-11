package native

import (
	"errors"
	"os"
	"path"
	"testing"
)

func TestColdInventoryRejectsNamesJSONCannotRoundTrip(t *testing.T) {
	c, f, _ := backupFixture(t)
	putTest(t, f, path.Join(c.paths.Data, "logs", "legacy-\xff.txt"), []byte("synthetic bytes"), 0600)
	got, err := c.InventoryData()
	if err == nil {
		t.Fatalf("reported a valid inventory for %d entries even though encoding/json rewrites the legacy filename", got.EntryCount)
	}
	if err.Error() != "unsafe_data_name" {
		t.Fatalf("expected safe typed name refusal, got %v", err)
	}
}

func TestColdInventoryPreservesLiteralReplacementCharacter(t *testing.T) {
	c, f, _ := backupFixture(t)
	filename := "logs/unicode-\ufffd.txt"
	putTest(t, f, path.Join(c.paths.Data, filename), []byte("synthetic bytes"), 0600)
	got, err := c.InventoryData()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range got.Entries {
		if entry.Name == filename {
			return
		}
	}
	t.Fatal("valid Unicode filename changed or omitted")
}

func TestColdBackupRefusesLossyNameBeforePublishing(t *testing.T) {
	c, f, prior := backupFixture(t)
	filename := "legacy-\xff.txt"
	name := path.Join(c.paths.Data, "logs", filename)
	content := []byte("untouched synthetic bytes")
	putTest(t, f, name, content, 0600)

	receipt, err := c.Backup("tx-utf8", prior)
	if err == nil || err.Error() != "unsafe_data_name" || receipt != (BackupReceipt{}) {
		t.Fatalf("backup returned receipt %+v, error %v; expected name refusal without receipt", receipt, err)
	}
	backup := path.Join(c.paths.Control, "backups", "tx-utf8")
	for _, target := range []string{backup, path.Join(backup, "verified.json")} {
		if _, err = f.Stat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup publication should not exist: %v", err)
		}
	}
	names, err := f.Names(path.Dir(name))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, child := range names {
		found = found || child == filename
	}
	if !found {
		t.Fatal("original byte-exact filename was removed or replaced")
	}
	loc, err := f.resolve(name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(loc)
	if err != nil || string(got) != string(content) {
		t.Fatalf("source bytes changed or disappeared: %v", err)
	}
}
