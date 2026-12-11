package native

import (
	"os"
	"path"
	"testing"
)

func TestVerifyBackupRecountsReceiptTotalsReadOnly(t *testing.T) {
	c, f, inv := backupFixture(t)
	var installation InstallationReceipt
	if err := readRecord(c, "receipt.json", &installation); err != nil {
		t.Fatal(err)
	}
	const id = "review-cold-recovery"
	tx := Transaction{Format: "happy-transaction-v1", ID: id, Operation: "upgrade", Owner: c.owner, OldRelease: installation.Release, NewRelease: installation.Release, SelectedRelease: installation.Release, OldUnitSHA256: installation.UnitSHA256, NewUnitSHA256: installation.UnitSHA256, Phase: "stopped", GateState: "blocked", Attempts: []Attempt{}}
	putTest(t, f, path.Join(c.paths.Control, "transaction.json"), mustJSON(tx), 0600)
	valid, err := c.Backup(id, inv)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.VerifyBackup(valid, inv); err != nil {
		t.Fatalf("clean backup refused: %v", err)
	}
	receiptFile, err := f.resolve(path.Join(c.paths.Control, "backups", id, "verified.json"))
	if err != nil {
		t.Fatal(err)
	}
	sourceFile, err := f.resolve(path.Join(c.paths.Data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	sourceBefore, err := os.ReadFile(sourceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*BackupReceipt)
	}{
		{"entries", func(r *BackupReceipt) { r.EntryCount++ }},
		{"bytes", func(r *BackupReceipt) { r.Bytes-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := valid
			tc.edit(&changed)
			changedRaw := mustJSON(changed)
			if err := os.WriteFile(receiptFile, changedRaw, 0600); err != nil {
				t.Fatal(err)
			}
			// Settlement uses this read-back receipt as its expected value, not an independent total.
			var observed BackupReceipt
			if err := readRecord(c, path.Join("backups", id, "verified.json"), &observed); err != nil {
				t.Fatal(err)
			}
			if err := c.VerifyBackup(observed, inv); err == nil || err.Error() != "backup_receipt_totals_mismatch" {
				t.Fatalf("observed incorrect totals were not refused: %v", err)
			}
			if got, err := os.ReadFile(receiptFile); err != nil || string(got) != string(changedRaw) {
				t.Fatalf("verification modified the receipt: %v", err)
			}
			if got, err := os.ReadFile(sourceFile); err != nil || string(got) != string(sourceBefore) {
				t.Fatalf("verification modified source data: %v", err)
			}
		})
	}
}
