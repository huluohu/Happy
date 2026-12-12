package native

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestApplicationOnlyBackupEnvelopeValidatesClosedReceipt(t *testing.T) {
	valid := BackupReceipt{ID: "fixture-original", InventorySHA256: strings.Repeat("a", 64), MetadataSHA256: strings.Repeat("b", 64), EntryCount: 5, Bytes: 250}
	encode := func(v BackupReceipt) []byte {
		t.Helper()
		raw, err := json.Marshal(appBackupEnvelope{Scope: appBackupReceiptScope, Content: v})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if got, err := decodeAppBackupEnvelope(encode(valid)); err != nil || got.Content != valid {
		t.Fatal("valid application-only envelope changed", err)
	}
	plain, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeAppBackupEnvelope(plain); err == nil {
		t.Fatal("upgrade receipt admitted as standalone")
	}
	for _, m := range []struct {
		name string
		edit func(*BackupReceipt)
	}{
		{"empty_id", func(x *BackupReceipt) { x.ID = "" }},
		{"bad_inventory", func(x *BackupReceipt) { x.InventorySHA256 = "" }},
		{"bad_metadata", func(x *BackupReceipt) { x.MetadataSHA256 = "not-a-pin" }},
		{"negative_bytes", func(x *BackupReceipt) { x.Bytes = -1 }},
		{"oversize", func(x *BackupReceipt) { x.Bytes = maxBackupBytes + 1 }},
		{"overentries", func(x *BackupReceipt) { x.EntryCount = maxBackupEntries + 1 }},
	} {
		t.Run(m.name, func(t *testing.T) {
			x := valid
			m.edit(&x)
			if _, err := decodeAppBackupEnvelope(encode(x)); err == nil {
				t.Fatal("invalid app-only receipt decoded")
			}
		})
	}
}
