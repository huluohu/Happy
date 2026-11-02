package identity

import (
	"strings"
	"testing"
)

func TestOwnProfileChangesOnlyDisplayNameAndRevision(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	verifier, e := NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic profile reader fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e = b.Apply(owner.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "profile-reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{"synthetic-service"}}, Verifier: verifier})
	if e != nil {
		t.Fatal(e)
	}
	reader := b.Accounts()[1]
	changed, e := b.ApplyProfile(reader.ID, b.Version(), "新显示名")
	if e != nil {
		t.Fatal(e)
	}
	current, e := changed.Resolve(reader.ID, reader.AuthVersion)
	if e != nil {
		t.Fatal("display update revoked unchanged authority", e)
	}
	if current.DisplayName != "新显示名" || current.Username != reader.Username || current.Role != reader.Role || current.Scoped != reader.Scoped || len(current.ServiceNames) != 1 || current.ServiceNames[0] != "synthetic-service" || current.AuthVersion != reader.AuthVersion || current.Revision != reader.Revision+1 || changed.Version() != b.Version()+1 {
		t.Fatal("profile altered authority or failed versioning")
	}
	if b.Accounts()[1].DisplayName != "Reader" || changed.Accounts()[0].DisplayName != owner.DisplayName {
		t.Fatal("profile mutated old or foreign identity")
	}
	if _, e := changed.ApplyProfile(reader.ID, b.Version(), "Other"); e == nil || e.Error() != "identity_conflict" {
		t.Fatal("stale identity version accepted", e)
	}
	if _, e := changed.ApplyProfile(reader.ID, changed.Version(), "新显示名"); e == nil || e.Error() != "identity_unchanged" {
		t.Fatal("unchanged profile incremented version", e)
	}
}
func TestOwnProfileRejectsInvalidOrInactiveIdentity(t *testing.T) {
	b := testBook(t)
	owner := b.Accounts()[0]
	for _, name := range []string{"", "  ", "invisible\u200bname", string([]byte{0xff}), strings.Repeat("a", 81)} {
		if _, e := b.ApplyProfile(owner.ID, b.Version(), name); e == nil {
			t.Fatal("invalid display accepted")
		}
	}
	if _, e := b.ApplyProfile("missing", b.Version(), "Valid"); e == nil || e.Error() != "unauthorized" {
		t.Fatal("missing actor accepted", e)
	}
	disabled, e := b.Apply(owner.ID, b.Version(), Change{Operation: "create", Account: Account{Username: "disabled-profile", DisplayName: "Disabled", Role: "viewer", Disabled: true}, Verifier: b.data.records[0].verifier})
	if e != nil {
		t.Fatal(e)
	}
	target := disabled.Accounts()[1]
	for _, deleted := range []bool{false, true} {
		if deleted {
			disabled, e = disabled.Apply(owner.ID, disabled.Version(), Change{Operation: "delete", TargetID: target.ID})
			if e != nil {
				t.Fatal(e)
			}
		}
		if _, e := disabled.ApplyProfile(target.ID, disabled.Version(), "Changed"); e == nil || e.Error() != "unauthorized" {
			t.Fatal("inactive profile changed", e)
		}
	}
	changed, e := b.ApplyProfile(owner.ID, b.Version(), "Owner renamed")
	if e != nil {
		t.Fatal("last owner profile blocked", e)
	}
	if changed.Accounts()[0].Role != "owner" || changed.Accounts()[0].Disabled {
		t.Fatal("last owner authority altered")
	}
}
