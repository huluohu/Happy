package firstrun

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestBaselinePolicyParsesLoadsAndIsDeterministic(t *testing.T) {
	raw, e := BaselinePolicy()
	if e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy(raw)
	if e != nil || policy == nil || policy.EntryCount() < 500 || policy.EntryCount() > 50000 {
		t.Fatalf("policy = %v, %v", policy, e)
	}
	if policy.Info().Source != BaselinePolicySource || policy.Info().License != BaselinePolicyLicense || policy.Info().Fingerprint == "" {
		t.Fatalf("info = %+v", policy.Info())
	}
	path := filepath.Join(privateTempDir(t), "password-policy.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	loaded, e := core.LoadAccountPolicy(path)
	if e != nil || loaded.EntryCount() != policy.EntryCount() {
		t.Fatalf("startup loader = %v, %v", loaded, e)
	}
	second, e := BaselinePolicy()
	if e != nil || !bytes.Equal(raw, second) {
		t.Fatalf("policy is not deterministic: %v", e)
	}
}

func TestBaselinePolicyBlocksLongWeakPasswords(t *testing.T) {
	raw, e := BaselinePolicy()
	if e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy(raw)
	if e != nil {
		t.Fatal(e)
	}
	passwords := policy.PasswordsFor("alice", "Alice")
	for _, weak := range []string{
		"aaaaaaaaaaaaaaaa", "00000000000000000000", "1111111111111111",
		"1234567890123456", "1234567890123456789", "0987654321098765",
		"qwertyuiopasdfghjkl", "Qwertyuiopasdfghjk", "QWERTYUIOPASDFGHJK", "qwertyuiopasdfghjklzxcvbnm",
		"zxcvbnmasdfghjklqwertyuiop", "asdfghjklqwertyuiopzxcvbnm",
		"1qaz2wsx3edc4rfv", "1qaz@WSX3edc$RFV", "qazwsxedcrfvtgby",
		"abcdefghijklmnop", "ABCDEFGHIJKLMNOP", "ponmlkjihgfedcba",
		"passwordpassword", "PasswordPassword", "password1234567890", "Password1234567890", "letmeinletmeinletm",
		"iloveyouiloveyou1", "iloveyou@gmail.com", "sunshine!!!!!!!!",
		"a123456789123456", "aa12345678912345", "qq12345678912345", "abc1234567891234", "woaini1314woaini1",
	} {
		if _, e = passwords.Hash(weak); e == nil {
			t.Fatalf("%q admitted", weak)
		}
	}
	for _, strong := range []string{"violet lantern river stone", "山有木兮木有枝心悦君兮君不知矣", "M7-quiet-harbor-lands"} {
		if _, e = passwords.Hash(strong); e != nil {
			t.Fatalf("%q rejected: %v", strong, e)
		}
	}
	for _, short := range []string{"password", "123456", "short"} {
		if _, e = passwords.Hash(short); e == nil {
			t.Fatalf("short %q admitted", short)
		}
	}
	for _, entry := range baselineLongPasswords {
		if utf8.RuneCountInString(entry) < 15 || utf8.RuneCountInString(entry) > 128 {
			t.Fatalf("baseline entry %q has %d code points", entry, utf8.RuneCountInString(entry))
		}
	}
}
