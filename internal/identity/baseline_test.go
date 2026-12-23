package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// weakAtAnyMinimum are well-known weak passwords from 8 to 30 code points.
// Whichever minimum an operator picks, none may be admitted.
var weakAtAnyMinimum = []string{
	"password", "12345678", "iloveyou", "qwerty123", "asdfghjk", "qwertyuiop", "123456789", "abc12345",
	"trustno1", "1234567890", "1qaz2wsx", "abcd1234", "a12345678", "asdf1234", "qwerty12", "qweasdzxc",
	"aa123456789", "woaini1314", "qwerty1234", "password12", "iloveyou1", "admin1234", "abcd123456",
	"aaaaaaaaa", "asdfghjkl", "aaaaaaaaaaaaaa", "passwordpassword", "PasswordPassword", "abc123abc123",
	"123456789012", "1234567890123456", "1234567890123456789", "0987654321098765", "qwertyuiopasdfghjkl",
	"Qwertyuiopasdfghjk", "QWERTYUIOPASDFGHJK", "qwertyuiopasdfghjklzxcvbnm", "zxcvbnmasdfghjklqwertyuiop",
	"asdfghjklqwertyuiopzxcvbnm", "1qaz2wsx3edc4rfv", "1qaz@WSX3edc$RFV", "qazwsxedcrfvtgby",
	"abcdefghijklmnop", "ABCDEFGHIJKLMNOP", "ponmlkjihgfedcba", "password1234567890", "Password1234567890",
	"letmeinletmeinletm", "iloveyouiloveyou1", "iloveyou@gmail.com", "sunshine!!!!!!!!", "a123456789123456",
	"aa12345678912345", "qq12345678912345", "abc1234567891234", "woaini1314woaini1",
}

func TestBuiltinPolicyIsUsableWithoutAnyFile(t *testing.T) {
	policy, e := BuiltinPolicy()
	if e != nil || policy == nil || policy.EntryCount() < 1000 || policy.EntryCount() > 50000 {
		t.Fatalf("policy = %v, %v", policy, e)
	}
	if policy.MinimumLength() != PasswordMinLength {
		t.Fatalf("minimum = %d", policy.MinimumLength())
	}
	if info := policy.Info(); len(info.Fingerprint) != 64 || info.Source == "" || info.License == "" {
		t.Fatalf("info = %+v", info)
	}
	if again, _ := BuiltinPolicy(); again != policy {
		t.Fatal("builtin policy is rebuilt on every call")
	}
	passwords := policy.PasswordsFor("admin", "管理员")
	for _, strong := range []string{"violet lantern river stone", "山有木兮木有枝心悦君兮君不知矣", "M7-quiet-harbor-lands", "correct-horse-battery"} {
		if e = passwords.ValidateAdmission(strong); e != nil {
			t.Fatalf("%q rejected: %v", strong, e)
		}
	}
	for _, weak := range []string{"passwordpassword", "PasswordPassword", "aaaaaaaaaaaaaaaa", "1234567890123456", "qwertyuiopasdfghjkl"} {
		if _, e = passwords.Hash(weak); e == nil || e.Error() != "password_blocked" {
			t.Fatalf("%q admitted: %v", weak, e)
		}
	}
	for _, short := range []string{"password1", "1234567", "short"} {
		if _, e = passwords.Hash(short); e == nil || e.Error() != "password_invalid" {
			t.Fatalf("short %q admitted: %v", short, e)
		}
	}
	if raw, _ := json.Marshal(policy); string(raw) != "{}" || strings.Contains(fmt.Sprintf("%#v", policy), "passwordpassword") {
		t.Fatal("builtin entries leaked through generic encoders")
	}
	var absent *PasswordPolicy
	if absent.MinimumLength() != PasswordMinLength || absent.EntryCount() != 0 {
		t.Fatal("absent policy did not fall back to the default minimum")
	}
}

func TestBuiltinPolicyCoversEveryMinimum(t *testing.T) {
	raw, e := BuiltinPolicyDocument()
	if e != nil || !bytes.Contains(raw, []byte(`{"version":1,`)) {
		t.Fatalf("document = %s, %v", raw, e)
	}
	for _, minimum := range []int{8, 12, 15, 20} {
		field := []byte(fmt.Sprintf(`{"minLength":%d,"version":1,`, minimum))
		policy, e := ParsePasswordPolicy(bytes.Replace(raw, []byte(`{"version":1,`), field, 1))
		if e != nil || policy.MinimumLength() != minimum {
			t.Fatalf("minimum %d: %v, %d", minimum, e, policy.MinimumLength())
		}
		passwords := policy.PasswordsFor("alice", "Alice")
		for _, weak := range weakAtAnyMinimum {
			if _, e = passwords.Hash(weak); e == nil {
				t.Fatalf("minimum %d admitted %q", minimum, weak)
			}
		}
		for _, strong := range []string{"violet lantern river stone", "山有木兮木有枝心悦君兮君不知矣", "M7-quiet-harbor-lands"} {
			if utf8.RuneCountInString(strong) < minimum {
				continue
			}
			if _, e = passwords.Hash(strong); e != nil {
				t.Fatalf("minimum %d rejected %q: %v", minimum, strong, e)
			}
		}
	}
	for _, entry := range baselineLongPasswords {
		if length := utf8.RuneCountInString(entry); length < 8 || length > 128 {
			t.Fatalf("baseline entry %q has %d code points", entry, length)
		}
	}
}

func TestBuiltinPolicyDocumentIsDeterministicAndLoadable(t *testing.T) {
	raw, e := BuiltinPolicyDocument()
	if e != nil || !json.Valid(raw) {
		t.Fatalf("document = %v", e)
	}
	if second, e := BuiltinPolicyDocument(); e != nil || !bytes.Equal(raw, second) {
		t.Fatal("document is not deterministic", e)
	}
	policy, e := ParsePasswordPolicy(raw)
	if e != nil {
		t.Fatal(e)
	}
	builtin, _ := BuiltinPolicy()
	if policy.Info() != builtin.Info() || policy.EntryCount() != builtin.EntryCount() {
		t.Fatal("builtin policy differs from its own document")
	}
}
