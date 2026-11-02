package identity

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func testBook(t *testing.T) Book {
	t.Helper()
	v, e := NewPasswords(allowed).Hash("synthetic account state fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewBook(Account{Username: "first-owner", DisplayName: "Synthetic owner", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestBookLastOwnerAndImmutableVersions(t *testing.T) {
	b := testBook(t)
	first := b.Accounts()[0]
	for _, change := range []Change{
		{Operation: "delete", TargetID: first.ID},
		{Operation: "update", TargetID: first.ID, Account: Account{Username: first.Username, DisplayName: "Owner", Role: "viewer"}},
		{Operation: "update", TargetID: first.ID, Account: Account{Username: first.Username, DisplayName: "Owner", Role: "owner", Disabled: true}},
		{Operation: "update", TargetID: first.ID, Account: Account{Username: first.Username, DisplayName: "Owner", Role: "owner", Scoped: true, ServiceNames: []string{"fixture"}}},
	} {
		if _, e := b.Apply(first.ID, b.Version(), change); e == nil || e.Error() != "last_owner" {
			t.Fatal("removed last instance owner", e)
		}
	}
	v, e := NewPasswords(allowed).Hash("second synthetic account fixture")
	if e != nil {
		t.Fatal(e)
	}
	next, e := b.Apply(first.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "second-owner", DisplayName: "Second", Role: "owner"}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	if b.Version() != 1 || len(b.Accounts()) != 1 || next.Version() != 2 {
		t.Fatal("mutable aggregate")
	}
	second := next.Accounts()[1]
	disabled, e := next.Apply(first.ID, 2, Change{Operation: "update", TargetID: first.ID, Account: Account{Username: first.Username, DisplayName: "First", Role: "owner", Disabled: true}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = disabled.Resolve(first.ID, first.AuthVersion); e == nil {
		t.Fatal("disabled session still resolves")
	}
	if _, e = disabled.Apply(second.ID, 2, Change{Operation: "delete", TargetID: second.ID}); e == nil || e.Error() != "identity_conflict" {
		t.Fatal("stale CAS accepted", e)
	}
	if _, e = disabled.Apply(second.ID, 3, Change{Operation: "delete", TargetID: second.ID}); e == nil || e.Error() != "last_owner" {
		t.Fatal("concurrent owners both removed", e)
	}
	if _, e = disabled.Apply(first.ID, 3, Change{Operation: "delete", TargetID: second.ID}); e == nil || e.Error() != "forbidden" {
		t.Fatal("disabled actor authorized", e)
	}
}

func TestBookScopeAndAuthorityChangeInvalidateOldSessions(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	v, e := NewPasswords(allowed).Hash("synthetic scoped account fixture")
	if e != nil {
		t.Fatal(e)
	}
	scopes := []string{"fixture"}
	b, e = b.Apply(owner.ID, 1, Change{Operation: "create", Account: Account{Username: "scoped-owner", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: scopes}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	scopes[0] = "mutated"
	scoped := b.Accounts()[1]
	if scoped.ServiceNames[0] != "fixture" {
		t.Fatal("input scope alias")
	}
	scoped.ServiceNames[0] = "mutated"
	if b.Accounts()[1].ServiceNames[0] != "fixture" {
		t.Fatal("projection scope alias")
	}
	if _, e = b.Apply(scoped.ID, 2, Change{Operation: "delete", TargetID: owner.ID}); e == nil || e.Error() != "forbidden" {
		t.Fatal("scoped administrator accepted", e)
	}
	updated, e := b.Apply(owner.ID, 2, Change{Operation: "update", TargetID: scoped.ID, Account: Account{Username: scoped.Username, DisplayName: "Read only", Role: "viewer"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = updated.Resolve(scoped.ID, scoped.AuthVersion); e == nil {
		t.Fatal("role change retained session")
	}
	if got, e := updated.Resolve(scoped.ID, scoped.AuthVersion+1); e != nil || got.Role != "viewer" || got.Revision != 2 {
		t.Fatal("new version invalid", e)
	}
}

func TestBookPrivatePersistenceAndStrictReload(t *testing.T) {
	b := testBook(t)
	raw, e := b.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	restored, e := ParseBook(raw)
	if e != nil {
		t.Fatal(e)
	}
	if restored.Version() != b.Version() || restored.Accounts()[0].ID != b.Accounts()[0].ID {
		t.Fatal("identity drift")
	}
	public, _ := json.Marshal(b)
	if string(public) != "{}" {
		t.Fatal("generic JSON reveals private book")
	}
	for _, value := range []string{fmt.Sprintf("%+v", b), fmt.Sprintf("%#v", struct{ book Book }{b})} {
		if strings.Contains(value, "argon2") || strings.Contains(value, "synthetic account state fixture") {
			t.Fatal("private state formatting leak")
		}
	}
	for _, bad := range [][]byte{[]byte(`{}`), append(raw, []byte(`{}`)...), []byte(strings.Replace(string(raw), `"schema":1`, `"schema":2`, 1)), []byte(strings.Replace(string(raw), `"role":"owner"`, `"role":"viewer"`, 1)), []byte(strings.Replace(string(raw), `m=19456`, `m=999999999`, 1)), []byte(strings.Replace(string(raw), `"schema":1`, `"extra":1,"schema":1`, 1))} {
		if _, e := ParseBook(bad); e == nil {
			t.Fatal("invalid private state accepted")
		}
	}
}

func TestBookRejectsDuplicateFieldsAndInvalidUTF8(t *testing.T) {
	b := testBook(t)
	raw, e := b.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{
		[]byte(strings.Replace(string(raw), `"schema":1`, `"schema":2,"schema":1`, 1)),
		[]byte(strings.Replace(string(raw), `"username":"first-owner"`, `"username":"forged","username":"first-owner"`, 1)),
		[]byte(strings.Replace(string(raw), `Synthetic owner`, string([]byte{0xff})+"ynthetic owner", 1)),
		[]byte(strings.Replace(string(raw), `"scoped":false`, `"scoped":null`, 1)),
		[]byte(strings.Replace(string(raw), `"disabled":false,`, ``, 1)),
		[]byte(strings.Replace(string(raw), `"role":"owner"`, `"Role":"owner"`, 1)),
	} {
		if _, e := ParseBook(bad); e == nil {
			t.Fatal("ambiguous/corrupt identity JSON accepted")
		}
	}
}

func TestBookTombstoneReservesIdentityAndValidatesInput(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	v, e := NewPasswords(allowed).Hash("synthetic second identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []Account{{Username: "UPPER", DisplayName: "X", Role: "viewer"}, {Username: "ok-name", DisplayName: "hidden\u200b", Role: "viewer"}, {Username: "ok-name", DisplayName: "X", Role: "root"}, {Username: "ok-name", DisplayName: "X", Role: "viewer", ServiceNames: []string{"fixture"}}} {
		if _, e := b.Apply(owner.ID, 1, Change{Operation: "create", Account: account, Verifier: v}); e == nil {
			t.Fatal("bad account admitted")
		}
	}
	b, e = b.Apply(owner.ID, 1, Change{Operation: "create", Account: Account{Username: "reader", DisplayName: "Reader", Role: "viewer"}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	reader := b.Accounts()[1]
	b, e = b.Apply(owner.ID, 2, Change{Operation: "delete", TargetID: reader.ID})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := b.Resolve(reader.ID, reader.AuthVersion+1); e == nil {
		t.Fatal("deleted identity resolves")
	}
	if _, e := b.Apply(owner.ID, 3, Change{Operation: "create", Account: Account{Username: "reader", DisplayName: "Reused", Role: "viewer"}, Verifier: v}); e == nil {
		t.Fatal("deleted username reused")
	}
}

func FuzzPrivateBookParser(f *testing.F) {
	v := newVerifier(verifierPrefix + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43))
	b, e := NewBook(Account{Username: "synthetic", DisplayName: "Synthetic", Role: "owner"}, v)
	if e != nil {
		f.Fatal(e)
	}
	raw, e := b.MarshalPrivate()
	if e != nil {
		f.Fatal(e)
	}
	f.Add(raw)
	f.Add([]byte(`{"schema":1,"accounts":null}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := ParseBook(raw)
		if e != nil {
			return
		}
		out, e := b.MarshalPrivate()
		if e != nil {
			t.Fatal(e)
		}
		if strings.TrimSpace(string(raw)) != string(out) {
			t.Fatal("noncanonical state admitted")
		}
		public, _ := json.Marshal(b)
		if string(public) != "{}" {
			t.Fatal("generic projection leak")
		}
	})
}
