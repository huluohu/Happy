package identity

import "testing"

func TestBookPasswordVerificationDoesNotConferAuthority(t *testing.T) {
	b := testBook(t)
	for _, input := range []struct {
		name, password string
		ok             bool
	}{{"first-owner", "synthetic account state fixture", true}, {"FIRST-OWNER", "synthetic account state fixture", true}, {"first-owner", "wrong synthetic password", false}, {"absent", "synthetic account state fixture", false}} {
		a, ok, e := b.VerifyPassword(input.name, input.password)
		if e != nil || ok != input.ok {
			t.Fatal("wrong verification result", ok, e)
		}
		if ok && a.Username != "first-owner" {
			t.Fatal("invented account")
		}
		if !ok && a.ID != "" {
			t.Fatal("failed login leaked account")
		}
	}
	passwordBudget <- struct{}{}
	passwordBudget <- struct{}{}
	defer func() { <-passwordBudget; <-passwordBudget }()
	for _, name := range []string{"first-owner", "absent"} {
		if _, _, e := b.VerifyPassword(name, "synthetic account state fixture"); e == nil || e.Error() != "password_busy" {
			t.Fatal("missing-user check bypassed derivation budget", e)
		}
	}
}
