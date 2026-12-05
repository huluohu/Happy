package native

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"
)

func TestRetainedRecordIsClosedAndTransactionBound(t *testing.T) {
	h, b := retainedFixture(t)
	out, e := Uninstall(context.Background(), h)
	if e != nil {
		t.Fatal(out, e)
	}
	name := "transactions/retained-" + out.TransactionID + ".json"
	raw, e := readBounded(h.fs, path.Join(ProductionPaths().Control, name), 16<<10)
	if e != nil {
		t.Fatal(e)
	}
	var obj map[string]any
	if e = json.Unmarshal(raw, &obj); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"format", "installID", "owner", "dataPath", "release", "unitSHA256", "removalTransactionID", "removalIntent", "removalIntentSHA256"} {
		if _, ok := obj[k]; !ok {
			t.Fatal("missing field", k)
		}
	}
	if len(obj) != 9 {
		t.Fatal("schema", obj)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"format":`, `"unknown":true,"format":`, 1), strings.Replace(string(raw), `"format":`, `"format":"happy-retained-v1","format":`, 1)} {
		if validateRecord(name, []byte(bad)) == nil {
			t.Fatal("ambiguous tombstone")
		}
	}
	p, _ := h.fs.resolve(path.Join(ProductionPaths().Control, name))
	obj["removalTransactionID"] = "another-valid-id"
	bad, _ := json.Marshal(obj)
	if e = os.WriteFile(p, bad, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: publicGate(t, h.transitionHost).InstallID}); e == nil {
		t.Fatal("cross-transaction tombstone accepted")
	}
}
func TestRetainedPublicationRejectsForeignIntentEvenWithMatchingDigest(t *testing.T) {
	h, _ := retainedFixture(t)
	h.fs.fail = "rename"
	h.fs.failPath = "/transactions/retained-"
	out, e := Uninstall(context.Background(), h)
	if e == nil || out.TransactionID == "" {
		t.Fatal(out, e)
	}
	h.fs.fail = ""
	tx := pendingTx(t, h.transitionHost)
	name := removalIntentName(tx.ID, tx.SelectedRelease.ManifestSHA256)
	raw, e := readBounded(h.fs, path.Join(ProductionPaths().Control, name), removalIntentLimit)
	if e != nil {
		t.Fatal(e)
	}
	var intent ReleaseRemovalIntent
	if e = decodeClosed(raw, removalIntentLimit, &intent); e != nil {
		t.Fatal(e)
	}
	intent.InstallID = "other-install"
	raw = mustJSON(intent)
	p, _ := h.fs.resolve(path.Join(ProductionPaths().Control, name))
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := h.OpenOwned(context.Background(), ProductionPaths(), goodOwner(), ExistingInstall)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	l, e := c.LockExistingState()
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	tomb := RetainedRecord{Format: "happy-retained-v1", InstallID: publicGate(t, h.transitionHost).InstallID, Owner: goodOwner(), DataPath: ProductionPaths().Data, Release: tx.SelectedRelease, UnitSHA256: selectedUnitHash(tx), RemovalTransactionID: tx.ID, RemovalIntent: name, RemovalIntentSHA256: digest(raw)}
	if e = writeRecord(c, retainedName(tx.ID), tomb); e == nil {
		t.Fatal("foreign intent granted tombstone")
	}
}
