package native

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"testing"
)

func TestBackupAppColdOperatorReceipt(t *testing.T) {
	h, _ := transitionFixture(t)
	paths := ProductionPaths()
	state := path.Join(paths.Data, "state.json")
	before, err := readBounded(h.fs, state, 1024)
	if err != nil {
		t.Fatal(err)
	}
	gate := publicGate(t, h)
	h.actions = nil
	out, err := BackupApp(context.Background(), h)
	if err != nil || out.Scope != "application-only" || out.Status != "verified" || !validID(out.BackupID) || !hashPattern.MatchString(out.ReceiptSHA256) {
		t.Fatalf("backup did not produce an application-only verified receipt: %+v %v", out, err)
	}
	base := path.Join(paths.Control, "backups", out.BackupID)
	raw, err := readBounded(h.fs, path.Join(base, "verified.json"), transactionLimit)
	envelope, decodeErr := decodeAppBackupEnvelope(raw)
	if err != nil || decodeErr != nil || digest(raw) != out.ReceiptSHA256 || envelope.Content.ID != out.BackupID {
		t.Fatalf("result does not bind the canonical receipt: %v", err)
	}
	if _, err := h.fs.Stat(path.Join(paths.Control, "transaction.json")); !os.IsNotExist(err) {
		t.Fatalf("standalone backup fabricated an upgrade transaction: %v", err)
	}
	if err := validateRecord(path.Join("backups", out.BackupID, "verified.json"), raw); err == nil {
		t.Fatal("upgrade rollback reader accepted standalone scope")
	}
	legacy, err := json.Marshal(envelope.Content)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRecord(path.Join("backups", out.BackupID, "verified.json"), legacy); err != nil {
		t.Fatalf("legacy backup record stopped decoding: %v", err)
	}
	if _, err := decodeAppBackupEnvelope(legacy); err == nil {
		t.Fatal("standalone verifier accepted upgrade scope")
	}
	copy, err := readBounded(h.fs, path.Join(base, "data", "state.json"), 1024)
	after, afterErr := readBounded(h.fs, state, 1024)
	if err != nil || afterErr != nil || string(copy) != string(before) || string(after) != string(before) ||
		len(h.actions) != 0 || publicGate(t, h) != gate || validateStoppedObservation(h.snap) != nil || h.snap.Unit.UnitFileState != "disabled" {
		t.Fatalf("backup did not preserve bytes or stopped selection: %v %v actions=%v", err, afterErr, h.actions)
	}
}

func TestBackupAppRefusesBeforeCopy(t *testing.T) {
	for _, scenario := range []string{"enabled", "active", "external", "malformed", "untrusted permissions"} {
		t.Run(scenario, func(t *testing.T) {
			h, _ := transitionFixture(t)
			p := ProductionPaths()
			reg := path.Join(p.Data, upgradeFolderRegistration)
			switch scenario {
			case "enabled":
				h.snap.Unit.UnitFileState = "enabled"
			case "active":
				if _, err := Start(context.Background(), h, false); err != nil {
					t.Fatal(err)
				}
			case "external":
				putTest(t, h.fs, reg, []byte(`{"store":"fs-0123456789abcdef0123456789abcdef","mediaRoot":"/owned/media"}`), 0600)
			case "malformed":
				putTest(t, h.fs, reg, []byte("not a registration"), 0600)
			case "untrusted permissions":
				putTest(t, h.fs, reg, []byte("unsafe"), 0644)
			}
			h.actions = nil
			out, err := BackupApp(context.Background(), h)
			items, readErr := h.fs.Names(path.Join(p.Control, "backups"))
			if err == nil || out.Status != "refused" || out.BackupID != "" || out.ReceiptSHA256 != "" ||
				(readErr != nil && !os.IsNotExist(readErr)) || len(items) != 0 || len(h.actions) != 0 {
				t.Fatalf("unapproved backup changed state: %+v err=%v items=%v readErr=%v actions=%v", out, err, items, readErr, h.actions)
			}
		})
	}
}
