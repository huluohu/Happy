package native

import (
	"encoding/json"
	"path"
	"strings"
	"testing"
)

func TestManagedBackupConsumerRequiresExactReceiptIDAndScope(t *testing.T) {
	receipt := BackupReceipt{ID: "origin-backup", InventorySHA256: strings.Repeat("a", 64), MetadataSHA256: strings.Repeat("b", 64), EntryCount: 4, Bytes: 100}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(id string) string { return path.Join("backups", id, "verified.json") }
	if err = validateRecord(lookup(receipt.ID), raw); err != nil {
		t.Fatal("legitimate managed receipt rejected", err)
	}
	standalone, err := json.Marshal(appBackupEnvelope{Scope: appBackupReceiptScope, Content: receipt})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeAppBackupEnvelope(standalone); err != nil {
		t.Fatal("legitimate app envelope refused", err)
	}
	if validateRecord(lookup(receipt.ID), standalone) == nil {
		t.Fatal("app-only envelope accepted by managed consumer")
	}
	if validateRecord(lookup(digest(standalone)), standalone) == nil {
		t.Fatal("app token accepted by managed consumer")
	}
	if validateRecord(lookup("another-transaction"), raw) == nil {
		t.Fatal("valid managed receipt was borrowed by another transaction")
	}
}
