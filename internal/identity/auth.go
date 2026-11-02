package identity

import "strings"

// VerifyPassword verifies material but grants no session or action authority.
// Missing/disabled/tombstoned identities still perform the fixed derivation;
// the gateway must re-resolve this immutable snapshot after it returns.
func (b Book) VerifyPassword(username, password string) (Account, bool, error) {
	name := ""
	if len(username) <= 48 {
		name = strings.ToLower(username)
	}
	verifier := newVerifier(verifierPrefix + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43))
	var selected Account
	found := false
	if b.data != nil && usernamePattern.MatchString(name) {
		for _, r := range b.data.records {
			if r.account.Username == name {
				verifier = r.verifier
				selected = r.account
				found = true
				break
			}
		}
	}
	ok, e := NewPasswords(nil).Verify(password, verifier)
	if e != nil {
		return Account{}, false, e
	}
	if !ok || !found || selected.Disabled || selected.Deleted {
		return Account{}, false, nil
	}
	return copyAccount(selected), true, nil
}
