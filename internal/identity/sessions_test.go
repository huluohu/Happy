package identity

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRevokeSessionsPreservesIdentityAndCredentialButRejectsOldAuthority(t *testing.T) {
	b := testBook(t)
	a := b.Accounts()[0]
	next, e := b.RevokeSessions(a.ID, a.ID, b.Version())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = next.Resolve(a.ID, a.AuthVersion); e == nil {
		t.Fatal("old authority survived")
	}
	newer, e := next.Resolve(a.ID, a.AuthVersion+1)
	if e != nil || newer.Revision != a.Revision+1 || newer.Role != a.Role || newer.Username != a.Username {
		t.Fatal("metadata changed", e)
	}
	before, _ := json.Marshal(b.Accounts())
	after, _ := json.Marshal(next.Accounts())
	if bytes.Equal(before, after) {
		t.Fatal("no identity version change")
	}
	if _, ok, e := next.VerifyPassword(a.Username, "synthetic account state fixture"); e != nil || !ok {
		t.Fatal("credential changed", e)
	}
	if _, e = b.RevokeSessions(a.ID, a.ID, b.Version()+1); e == nil {
		t.Fatal("stale version accepted")
	}
}

func TestRevokeSessionsViewerMayRevokeOnlyOwnAuthority(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	b, e := b.Apply(owner.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "synthetic-reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{"alpha"}}, Verifier: b.data.records[0].verifier})
	if e != nil {
		t.Fatal(e)
	}
	reader := b.Accounts()[1]
	if _, e = b.RevokeSessions(reader.ID, owner.ID, b.Version()); e == nil || e.Error() != "forbidden" {
		t.Fatal("foreign revocation", e)
	}
	next, e := b.RevokeSessions(reader.ID, reader.ID, b.Version())
	if e != nil {
		t.Fatal(e)
	}
	after := next.Accounts()[1]
	want := reader
	want.Revision++
	want.AuthVersion++
	a, _ := json.Marshal(after)
	w, _ := json.Marshal(want)
	if !bytes.Equal(a, w) {
		t.Fatal("revocation changed role/scope/metadata")
	}
	if next.data.records[1].verifier.encoded() != b.data.records[1].verifier.encoded() {
		t.Fatal("password changed")
	}
	if _, e = next.Resolve(owner.ID, owner.AuthVersion); e != nil {
		t.Fatal("last owner affected", e)
	}
}
