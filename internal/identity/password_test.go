package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func allowed(string) (bool, error) { return false, nil }

func TestPasswordRoundTripAndRedaction(t *testing.T) {
	p := NewPasswords(allowed)
	secret := "synthetic password fixture 2026"
	a, err := p.Hash(secret)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Hash(secret)
	if err != nil {
		t.Fatal(err)
	}
	if a.encoded() == b.encoded() {
		t.Fatal("salt reused")
	}
	for _, v := range []Verifier{a, b} {
		if ok, err := p.Verify(secret, v); err != nil || !ok {
			t.Fatalf("roundtrip: %v %v", ok, err)
		}
		if ok, err := p.Verify(secret+"wrong", v); err != nil || ok {
			t.Fatalf("wrong password: %v %v", ok, err)
		}
		for _, formatted := range []string{fmt.Sprint(v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), fmt.Sprintf("%s", v)} {
			if strings.Contains(formatted, secret) || strings.Contains(formatted, v.encoded()) || formatted != "[redacted password verifier]" {
				t.Fatal("verifier formatting leaks")
			}
		}
		for _, formatted := range []string{fmt.Sprintf("%#v", &v), fmt.Sprintf("%+v", struct{ V Verifier }{v}), fmt.Sprintf("%q", []Verifier{v}), fmt.Sprintf("%x", v)} {
			if strings.Contains(formatted, v.encoded()) || strings.Contains(formatted, secret) || !strings.Contains(formatted, "redacted password verifier") {
				t.Fatal("nested or alternate formatting leaks")
			}
		}
		data, _ := json.Marshal(v)
		if string(data) != "{}" {
			t.Fatal("public JSON exposes verifier")
		}
		for _, format := range []string{"%v", "%+v", "%#v"} {
			formatted := fmt.Sprintf(format, struct{ verifier Verifier }{v})
			if strings.Contains(formatted, v.encoded()) || strings.Contains(formatted, strings.Split(v.encoded(), "$")[5]) {
				t.Fatal("private wrapper formatting exposes verifier")
			}
		}
	}
}

func TestPasswordExactNormalizedLengthBoundaries(t *testing.T) {
	p := NewPasswords(allowed)
	for _, password := range []string{strings.Repeat("x", PasswordMinLength), strings.Repeat("x", 128), strings.Repeat("e\u0301", PasswordMinLength)} {
		if _, err := p.Hash(password); err != nil {
			t.Fatal("valid normalized boundary rejected", err)
		}
	}
	for _, password := range []string{strings.Repeat("x", PasswordMinLength-1), strings.Repeat("x", 129), strings.Repeat("e\u0301", PasswordMinLength-1), strings.Repeat("e\u0301", 129)} {
		if _, err := p.Hash(password); err == nil {
			t.Fatal("invalid normalized boundary accepted")
		}
	}
}

func TestPasswordAdmissionUsesConfiguredMinimum(t *testing.T) {
	for _, tc := range []struct{ minimum, shortest int }{
		{0, PasswordMinLength}, {8, 8}, {12, 12}, {16, 16}, {128, 128},
		{7, PasswordMinLength}, {129, PasswordMinLength}, {-1, PasswordMinLength},
	} {
		p := NewPasswords(allowed).WithMinimum(tc.minimum)
		if _, err := p.Hash(strings.Repeat("k", tc.shortest)); err != nil {
			t.Fatalf("minimum %d: %d code points rejected: %v", tc.minimum, tc.shortest, err)
		}
		short := strings.Repeat("k", tc.shortest-1)
		if _, err := p.Hash(short); err == nil || err.Error() != "password_invalid" {
			t.Fatalf("minimum %d: %d code points admitted: %v", tc.minimum, tc.shortest-1, err)
		}
		if err := p.ValidateAdmission(short); err == nil || err.Error() != "password_invalid" {
			t.Fatalf("minimum %d: admission check disagreed with Hash: %v", tc.minimum, err)
		}
	}
	original := NewPasswords(allowed)
	raised := original.WithMinimum(32)
	if _, err := original.Hash(strings.Repeat("k", 12)); err != nil {
		t.Fatal("WithMinimum changed the receiver", err)
	}
	v, err := raised.Hash(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	// A verifier that exists keeps working when the minimum is raised later.
	if ok, err := NewPasswords(allowed).WithMinimum(64).Verify(strings.Repeat("k", 32), v); err != nil || !ok {
		t.Fatal("a later minimum broke an existing verifier", err)
	}
}

func TestPasswordRealCrossInstanceConcurrency(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	defer close(release)
	policy := func(string) (bool, error) { entered <- struct{}{}; <-release; return false, nil }
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := NewPasswords(policy).Hash("synthetic concurrent fixture"); results <- err }()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent hashing never admitted")
		}
	}
	if _, err := NewPasswords(allowed).Hash("synthetic third instance"); err == nil || err.Error() != "password_busy" {
		t.Fatal("cross-instance budget bypass", err)
	}
	release <- struct{}{}
	release <- struct{}{}
	for range 2 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("concurrent derivation never completed")
		}
	}
}

func TestPasswordNormalizationAndPolicy(t *testing.T) {
	var seen string
	p := NewPasswords(func(s string) (bool, error) { seen = s; return false, nil })
	v, err := p.Hash("  cafe\u0301 synthetic password  ")
	if err != nil {
		t.Fatal(err)
	}
	if seen != "  café synthetic password  " {
		t.Fatal("not NFC or spaces changed")
	}
	if ok, err := p.Verify("  café synthetic password  ", v); err != nil || !ok {
		t.Fatal("normalization mismatch", err)
	}
	if ok, err := p.Verify("café synthetic password", v); err != nil || ok {
		t.Fatal("whitespace discarded", err)
	}
	if ok, err := NewPasswords(nil).Verify("  café synthetic password  ", v); err != nil || !ok {
		t.Fatal("new admission policy affected existing verifier", err)
	}
	for _, policy := range []Blocklist{nil, func(string) (bool, error) { return true, nil }, func(string) (bool, error) { return false, errors.New("synthetic private callback failure") }} {
		if _, err := NewPasswords(policy).Hash("synthetic password fixture"); err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Fatal("admission did not fail closed or leaked callback error")
		}
	}
	for _, s := range []string{"short", string([]byte{0xff}), strings.Repeat("界", 129), strings.Repeat("x", 1025)} {
		if _, err := p.Hash(s); err == nil {
			t.Fatal("invalid password admitted")
		}
	}
}

func TestPasswordVerifierStrictBoundsAndBudget(t *testing.T) {
	if _, err := NewPasswords(nil).Verify("synthetic password fixture", Verifier{}); err == nil || err.Error() != "password_verifier_invalid" {
		t.Fatal("zero verifier did not fail closed", err)
	}
	valid := "$argon2id$v=19$m=19456,t=2,p=1$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)
	if _, _, err := parseVerifier(newVerifier(valid)); err != nil {
		t.Fatal("fixed encoding rejected", err)
	}
	for _, s := range []string{"", strings.Repeat("x", 1024), strings.Replace(valid, "19456", "999999999", 1), strings.Replace(valid, "t=2", "t=1", 1), strings.Replace(valid, "v=19", "v=18", 1), valid + "=", valid + "$x", strings.Replace(valid, "argon2id", "argon2i", 1)} {
		if _, _, err := parseVerifier(newVerifier(s)); err == nil {
			t.Fatal("malformed/hostile verifier accepted")
		}
	}
	passwordBudget <- struct{}{}
	passwordBudget <- struct{}{}
	defer func() { <-passwordBudget; <-passwordBudget }()
	p := NewPasswords(allowed)
	if _, err := p.Hash("synthetic password fixture"); err == nil || err.Error() != "password_busy" {
		t.Fatal("hash budget bypass", err)
	}
	if _, err := p.Verify("synthetic password fixture", newVerifier(valid)); err == nil || err.Error() != "password_busy" {
		t.Fatal("verify budget bypass", err)
	}
}

func FuzzPasswordVerifierParser(f *testing.F) {
	f.Add("$argon2id$v=19$m=19456,t=2,p=1$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43))
	f.Add("$argon2id$v=19$m=4294967295,t=99999999,p=255$x$x")
	f.Fuzz(func(t *testing.T, s string) {
		salt, hash, err := parseVerifier(newVerifier(s))
		if err == nil && (len(salt) != 16 || len(hash) != 32) {
			t.Fatal("unbounded parsed material")
		}
	})
}

func BenchmarkPasswordHash(b *testing.B) {
	p := NewPasswords(allowed)
	for b.Loop() {
		if _, err := p.Hash("synthetic benchmark password"); err != nil {
			b.Fatal(err)
		}
	}
}

// Rejecting policy or normalization must agree before work is admitted to Argon2.
func TestPasswordAdmissionMatchesHashPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, password, code string
		policy               Blocklist
	}{
		{"valid", "  cafe\u0301 synthetic password  ", "", allowed},
		{"short", "short", "password_invalid", allowed},
		{"normalized-short", strings.Repeat("e\u0301", PasswordMinLength-1), "password_invalid", allowed},
		{"normalized-max", strings.Repeat("e\u0301", 128), "", allowed},
		{"too-long", strings.Repeat("x", 129), "password_invalid", allowed},
		{"byte-bound", strings.Repeat("x", 1025), "password_invalid", allowed},
		{"utf8", string([]byte{0xff}), "password_invalid", allowed},
		{"unavailable", "synthetic admission password", "password_policy_unavailable", nil},
		{"blocked", "synthetic admission password", "password_blocked", func(string) (bool, error) { return true, nil }},
		{"private-error", "synthetic admission password", "password_policy_unavailable", func(string) (bool, error) { return false, errors.New("private-secret") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPasswords(tc.policy)
			err := p.ValidateAdmission(tc.password)
			_, hashErr := p.Hash(tc.password)
			for _, e := range []error{err, hashErr} {
				if tc.code == "" {
					if e != nil {
						t.Fatal(e)
					}
				} else if e == nil || e.Error() != tc.code {
					t.Fatalf("want %s, got %v", tc.code, e)
				}
			}
		})
	}
	passwordBudget <- struct{}{}
	passwordBudget <- struct{}{}
	defer func() { <-passwordBudget; <-passwordBudget }()
	var seen string
	p := NewPasswords(func(s string) (bool, error) { seen = s; return false, nil })
	if e := p.ValidateAdmission("  cafe\u0301 synthetic password  "); e != nil || seen != "  café synthetic password  " {
		t.Fatal("admission used budget or changed normalization", e)
	}
}
