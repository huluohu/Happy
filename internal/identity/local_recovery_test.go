package identity

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestLocalReservedFirstOwnerUsesExactIdentity(t *testing.T) {
	b := testBook(t)
	id, epoch := NewAccountID(), NewAccountID()
	a := Account{Username: "reserved-owner", DisplayName: "Isolated owner", Role: "owner"}
	first, e := NewBookReserved(a, b.data.records[0].verifier, id, epoch)
	if e != nil || first.Version() != 1 || first.Epoch() != epoch || first.Accounts()[0].ID != id {
		t.Fatal("reserved identity changed", e)
	}
	for _, bad := range []Account{{Username: a.Username, DisplayName: a.DisplayName, Role: "viewer"}, {Username: a.Username, DisplayName: a.DisplayName, Role: "owner", Scoped: true}, {Username: a.Username, DisplayName: a.DisplayName, Role: "owner", Disabled: true}} {
		if _, e = NewBookReserved(bad, b.data.records[0].verifier, id, epoch); e == nil {
			t.Fatal("invalid initial authority accepted")
		}
	}
	if _, e = NewBookReserved(a, b.data.records[0].verifier, "", epoch); e == nil {
		t.Fatal("missing reservation accepted")
	}
	if _, e = NewBookReserved(a, Verifier{}, id, epoch); e == nil {
		t.Fatal("missing verifier accepted")
	}
}

func TestLocalRecoveryRotatesEpochAndOnlyOwnerCredential(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	b, e := b.Apply(owner.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "isolated-reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{"alpha"}}, Verifier: b.data.records[0].verifier})
	if e != nil {
		t.Fatal(e)
	}
	before, _ := b.MarshalPrivate()
	v, e := NewPasswords(allowed).Hash("isolated replacement recovery fixture")
	if e != nil {
		t.Fatal(e)
	}
	epoch := NewAccountID()
	next, e := b.RecoverOwner(owner.ID, b.Version(), v, epoch)
	if e != nil || next.Version() != b.Version()+1 || next.Epoch() != epoch {
		t.Fatal("recovery failed", e)
	}
	want := b.Accounts()
	want[0].Revision++
	want[0].AuthVersion++
	w, _ := json.Marshal(want)
	got, _ := json.Marshal(next.Accounts())
	if !bytes.Equal(w, got) || next.data.records[1].verifier.encoded() != b.data.records[1].verifier.encoded() {
		t.Fatal("recovery changed grants or another verifier")
	}
	unchanged, _ := b.MarshalPrivate()
	if !bytes.Equal(before, unchanged) {
		t.Fatal("source book mutated")
	}
	if _, ok, e := next.VerifyPassword(owner.Username, "synthetic account state fixture"); e != nil || ok {
		t.Fatal("old credential survived", e)
	}
	if _, ok, e := next.VerifyPassword(owner.Username, "isolated replacement recovery fixture"); e != nil || !ok {
		t.Fatal("new verifier unavailable", e)
	}
	if _, e = next.Resolve(owner.ID, owner.AuthVersion); e == nil {
		t.Fatal("old owner authentication version survived")
	}
	for _, target := range []string{"missing", b.Accounts()[1].ID} {
		if _, e = b.RecoverOwner(target, b.Version(), v, NewAccountID()); e == nil {
			t.Fatal("recovery promoted or created an account")
		}
	}
	if _, e = b.RecoverOwner(owner.ID, b.Version()+1, v, NewAccountID()); e == nil {
		t.Fatal("stale recovery accepted")
	}
	if _, e = b.RecoverOwner(owner.ID, b.Version(), v, b.Epoch()); e == nil {
		t.Fatal("old epoch reused")
	}
}

func TestLocalIntentBindingHasSeparateAuthorityAndRealZeroVersion(t *testing.T) {
	local, e := NewLocalBinding("local-custody:501", "isolated-controller", "isolated-generation", 0, 0, "identity.local_initialize", "exact-private-state-binding")
	if e != nil {
		t.Fatal("actual zero-version initialization rejected", e)
	}
	if _, e = NewBinding("local-custody:501", "isolated-controller", "isolated-generation", 0, 0, 0, "identity.local_initialize", "exact-private-state-binding"); e == nil {
		t.Fatal("account authority accepts a forged zero-version proof")
	}
	intents, e := NewIntents(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	ref, e := intents.Put(local, []byte("isolated verifier bytes"))
	if e != nil {
		t.Fatal(e)
	}
	foreign, _ := NewLocalBinding("local-custody:501", "isolated-controller", "isolated-generation", 1, 0, "identity.local_initialize", "exact-private-state-binding")
	if _, e = intents.Take(ref, foreign); e == nil {
		t.Fatal("different source version opened local intent")
	}
	foreign = Binding{data: &bindingData{Authority: "account", Actor: "local-custody:501", Session: "isolated-controller", Epoch: "isolated-generation", AuthVersion: 1, IdentityVersion: 1, Operation: "identity.local_initialize", Parameters: "exact-private-state-binding"}}
	if _, e = intents.Take(ref, foreign); e == nil {
		t.Fatal("account domain opened local authority")
	}
	raw, e := intents.Take(ref, local)
	if e != nil || string(raw) != "isolated verifier bytes" {
		t.Fatal("valid proof unavailable", e)
	}
	clear(raw)
	if _, e = intents.Take(ref, local); e == nil {
		t.Fatal("local proof replayed")
	}
}
