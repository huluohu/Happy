package identity

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const syntheticPolicyJSON = `{"version":1,"source":"project synthetic fixtures only","license":"CC0 test data","entries":["synthetic blocked passphrase","e\u0301 weak synthetic value"]}`

func TestLocalPolicyBlocksListedAndContextualPasswordsWithoutChangingVerification(t *testing.T) {
	p, e := ParsePasswordPolicy([]byte(syntheticPolicyJSON))
	if e != nil {
		t.Fatal(e)
	}
	info := p.Info()
	if len(info.Fingerprint) != 64 || info.Source != "project synthetic fixtures only" {
		t.Fatal("missing policy provenance")
	}
	passwords := p.PasswordsFor("synthetic-user", "Synthetic Name")
	for _, bad := range []string{"synthetic blocked passphrase", "é weak synthetic value", "prefix SYNTHETIC-USER suffix", "prefix synthetic name suffix"} {
		if _, e = passwords.Hash(bad); e == nil || e.Error() != "password_blocked" {
			t.Fatal("listed/context password admitted", e)
		}
	}
	good, e := passwords.Hash("  independent fixture secret  ")
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := NewPasswords(nil).Verify("  independent fixture secret  ", good); e != nil || !ok {
		t.Fatal("missing admission policy broke login", e)
	}
	raw, _ := json.Marshal(p)
	if string(raw) != "{}" || strings.Contains(fmt.Sprintf("%#v", p), "blocked passphrase") {
		t.Fatal("policy entries leaked")
	}
	var absent *PasswordPolicy
	if _, e = absent.PasswordsFor("x", "y").Hash("independent fixture secret"); e == nil || e.Error() != "password_policy_unavailable" {
		t.Fatal("missing policy admitted secret", e)
	}
}
func TestLocalPolicyStrictBoundsAndCanonicalFingerprint(t *testing.T) {
	p, e := ParsePasswordPolicy([]byte(syntheticPolicyJSON))
	if e != nil {
		t.Fatal(e)
	}
	alternate := `{"entries":["é weak synthetic value","synthetic blocked passphrase"],"license":"CC0 test data","source":"project synthetic fixtures only","version":1}`
	q, e := ParsePasswordPolicy([]byte(alternate))
	if e != nil || p.Info().Fingerprint != q.Info().Fingerprint {
		t.Fatal("equivalent normalized policy identity changed", e)
	}
	for _, raw := range []string{`{}`, `null`, strings.Replace(syntheticPolicyJSON, "synthetic blocked passphrase", `\ud800 invalid policy value`, 1), strings.Replace(syntheticPolicyJSON, `"version":1`, `"version":1,"version":1`, 1), strings.Replace(syntheticPolicyJSON, `"version":1`, `"Version":1`, 1), strings.Replace(syntheticPolicyJSON, `"version":1`, `"version":2`, 1), strings.Replace(syntheticPolicyJSON, `"license":"CC0 test data"`, `"license":""`, 1), strings.Replace(syntheticPolicyJSON, `"synthetic blocked passphrase"`, `"é weak synthetic value"`, 1), syntheticPolicyJSON + `{}`, `{"version":1,"source":"s","license":"l","entries":[]}`} {
		if _, e = ParsePasswordPolicy([]byte(raw)); e == nil {
			t.Fatal("malformed/ambiguous policy admitted")
		}
	}
	if _, e = ParsePasswordPolicy([]byte(strings.Repeat("x", (4<<20)+1))); e == nil {
		t.Fatal("oversized policy admitted")
	}
}
func TestPolicyOptionalMinimumLength(t *testing.T) {
	base := `{"version":1,"source":"project synthetic fixtures only","license":"CC0 test data","entries":["synthetic blocked passphrase"]`
	for _, tc := range []struct {
		field string
		want  int
	}{
		{``, PasswordMinLength}, {`,"minLength":8`, 8}, {`,"minLength":16`, 16}, {`,"minLength":128`, 128},
	} {
		policy, e := ParsePasswordPolicy([]byte(base + tc.field + `}`))
		if e != nil || policy.MinimumLength() != tc.want {
			t.Fatalf("%s: %v, %d", tc.field, e, policy.MinimumLength())
		}
		passwords := policy.PasswordsFor("synthetic-user", "Synthetic Name")
		if e = passwords.ValidateAdmission(strings.Repeat("k", tc.want)); e != nil {
			t.Fatalf("%s: %d code points rejected: %v", tc.field, tc.want, e)
		}
		if e = passwords.ValidateAdmission(strings.Repeat("k", tc.want-1)); e == nil || e.Error() != "password_invalid" {
			t.Fatalf("%s: %d code points admitted: %v", tc.field, tc.want-1, e)
		}
		if tc.want <= 28 {
			if _, e = passwords.Hash("synthetic blocked passphrase"); e == nil || e.Error() != "password_blocked" {
				t.Fatalf("%s: listed password admitted: %v", tc.field, e)
			}
		}
	}
	raised, _ := ParsePasswordPolicy([]byte(base + `,"minLength":16}`))
	reordered, e := ParsePasswordPolicy([]byte(`{"minLength":16,"version":1,"source":"project synthetic fixtures only","license":"CC0 test data","entries":["synthetic blocked passphrase"]}`))
	if e != nil || raised.Info().Fingerprint != reordered.Info().Fingerprint {
		t.Fatal("key order changed the policy identity", e)
	}
	defaults, _ := ParsePasswordPolicy([]byte(base + `}`))
	if raised.Info().Fingerprint == defaults.Info().Fingerprint {
		t.Fatal("a different minimum kept the policy identity")
	}
	for _, field := range []string{`,"minLength":7`, `,"minLength":129`, `,"minLength":0`, `,"minLength":-8`, `,"minLength":12.5`, `,"minLength":12.0`, `,"minLength":1.2e1`, `,"minLength":"12"`, `,"minLength":true`, `,"minLength":null`, `,"minLength":16,"minLength":16`, `,"MinimumLength":16`} {
		if _, e = ParsePasswordPolicy([]byte(base + field + `}`)); e == nil || e.Error() != "password_policy_unavailable" {
			t.Fatalf("%s admitted: %v", field, e)
		}
	}
}
func TestPolicyWithMinimumKeepsEntriesAndChangesIdentity(t *testing.T) {
	base, e := ParsePasswordPolicy([]byte(syntheticPolicyJSON))
	if e != nil {
		t.Fatal(e)
	}
	raised, e := base.WithMinimum(16)
	if e != nil || raised.MinimumLength() != 16 || raised.EntryCount() != base.EntryCount() {
		t.Fatalf("raised policy: %v, %d entries", e, raised.EntryCount())
	}
	if raised.Info().Fingerprint == base.Info().Fingerprint || raised.Info().Source != base.Info().Source {
		t.Fatal("a changed minimum kept the policy identity")
	}
	// The same policy declared in a file has the same identity.
	declared, e := ParsePasswordPolicy([]byte(`{"version":1,"source":"project synthetic fixtures only","license":"CC0 test data","entries":["synthetic blocked passphrase","e\u0301 weak synthetic value"],"minLength":16}`))
	if e != nil || declared.Info().Fingerprint != raised.Info().Fingerprint {
		t.Fatal("a derived policy differs from the same declared one", e)
	}
	if base.MinimumLength() != PasswordMinLength {
		t.Fatal("WithMinimum changed the receiver")
	}
	passwords := raised.PasswordsFor("synthetic-user", "Synthetic Name")
	if e = passwords.ValidateAdmission(strings.Repeat("k", 16)); e != nil {
		t.Fatal(e)
	}
	if e = passwords.ValidateAdmission(strings.Repeat("k", 15)); e == nil || e.Error() != "password_invalid" {
		t.Fatal("the derived minimum was not applied", e)
	}
	if _, e = passwords.Hash("synthetic blocked passphrase"); e == nil || e.Error() != "password_blocked" {
		t.Fatal("a derived policy lost the base entries", e)
	}
	passwords = base.PasswordsFor("synthetic-user", "Synthetic Name")
	if _, e = passwords.Hash("synthetic blocked passphrase"); e == nil || e.Error() != "password_blocked" {
		t.Fatal("the base policy changed", e)
	}
	for _, minimum := range []int{7, 129, 0, -1} {
		if _, e = base.WithMinimum(minimum); e == nil || e.Error() != "password_policy_unavailable" {
			t.Fatal("out-of-range minimum accepted", minimum, e)
		}
	}
	var absent *PasswordPolicy
	if _, e = absent.WithMinimum(16); e == nil || e.Error() != "password_policy_unavailable" {
		t.Fatal("absent policy derived", e)
	}
}

func TestPrivateVerifierHandoffHasNoGenericEncoding(t *testing.T) {
	v, e := NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic verifier handoff")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := v.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	restored, e := ParsePrivateVerifier(raw)
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := NewPasswords(nil).Verify("synthetic verifier handoff", restored); e != nil || !ok {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{nil, append(append([]byte{}, raw...), byte('\n')), []byte(strings.Repeat("x", 2049))} {
		if _, e = ParsePrivateVerifier(bad); e == nil {
			t.Fatal("noncanonical private verifier accepted")
		}
	}
	public, _ := json.Marshal(restored)
	if string(public) != "{}" || strings.Contains(fmt.Sprint(restored), "$argon2") {
		t.Fatal("verifier escaped private handoff")
	}
}

func TestPreparedCreationRetainsServerReservedIdentity(t *testing.T) {
	b := testBook(t)
	actor := b.Accounts()[0].ID
	v, e := NewPasswords(allowed).Hash("reserved synthetic account fixture")
	if e != nil {
		t.Fatal(e)
	}
	reserved := NewAccountID()
	draft := Account{Username: "prepared-user", DisplayName: "Prepared", Role: "viewer", Scoped: true, ServiceNames: []string{}}
	if !ValidNewAccount(draft) {
		t.Fatal("valid metadata rejected")
	}
	bad := draft
	bad.ID = reserved
	if ValidNewAccount(bad) {
		t.Fatal("client ID admitted as metadata")
	}
	next, e := b.Apply(actor, b.Version(), Change{Operation: "create", ReservedID: reserved, Account: draft, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	if next.Accounts()[1].ID != reserved {
		t.Fatal("reviewed ID replaced at creation")
	}
	if _, e = next.Apply(actor, next.Version(), Change{Operation: "create", ReservedID: reserved, Account: Account{Username: "other-user", DisplayName: "Other", Role: "viewer"}, Verifier: v}); e == nil {
		t.Fatal("duplicate reserved ID admitted")
	}
	if _, e = b.Apply(actor, b.Version(), Change{Operation: "create", ReservedID: "bad", Account: draft, Verifier: v}); e == nil {
		t.Fatal("invalid reservation admitted")
	}
}
