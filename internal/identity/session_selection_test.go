package identity

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRecordSessionSelectionChangesOnlyBookVersion(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	next, e := b.RecordSessionSelection(owner.ID, owner.ID, b.Version())
	if e != nil {
		t.Fatal(e)
	}
	before, _ := json.Marshal(b.Accounts())
	after, _ := json.Marshal(next.Accounts())
	if !bytes.Equal(before, after) || next.Version() != b.Version()+1 || next.Epoch() != b.Epoch() {
		t.Fatal("selective record altered account authority")
	}
	if _, e = next.Resolve(owner.ID, owner.AuthVersion); e != nil {
		t.Fatal("unselected authority lost", e)
	}
	if _, ok, e := next.VerifyPassword(owner.Username, "synthetic account state fixture"); e != nil || !ok {
		t.Fatal("password changed", e)
	}
	if _, e = b.RecordSessionSelection(owner.ID, owner.ID, b.Version()+1); e == nil {
		t.Fatal("stale version admitted")
	}
	if _, e = b.RecordSessionSelection("missing", owner.ID, b.Version()); e == nil {
		t.Fatal("missing actor admitted")
	}
}

func TestRecordSessionSelectionEnforcesSubjectAuthority(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	b, e := b.Apply(owner.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "selection-reader", DisplayName: "Selection reader", Role: "viewer", Scoped: true, ServiceNames: []string{"alpha"}}, Verifier: b.data.records[0].verifier})
	if e != nil {
		t.Fatal(e)
	}
	reader := b.Accounts()[1]
	if _, e = b.RecordSessionSelection(reader.ID, owner.ID, b.Version()); e == nil || e.Error() != "forbidden" {
		t.Fatal("foreign selection recorded", e)
	}
	if _, e = b.RecordSessionSelection(reader.ID, reader.ID, b.Version()); e != nil {
		t.Fatal("self record denied", e)
	}
	if _, e = b.RecordSessionSelection(owner.ID, "missing", b.Version()); e == nil {
		t.Fatal("missing target recorded")
	}
}
