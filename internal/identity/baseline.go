package identity

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	BuiltinPolicySource  = "Happy built-in baseline: project-authored common weak passwords"
	BuiltinPolicyLicense = "Authored by the Happy project; no third-party dataset"

	// The shortest minimum an operator can pick is passwordMinLengthFloor, so
	// the baseline needs every entry that could otherwise be chosen.
	baselineMinimumLength = passwordMinLengthFloor
	baselineMaximumLength = PasswordMaxLength
)

// BuiltinPolicy is the weak-password baseline every installation has without
// supplying a file. It is a small project-authored list, not a certified
// compromised-password dataset; -password-policy replaces it with an
// approved one.
func BuiltinPolicy() (*PasswordPolicy, error) { return builtinPolicy() }

var builtinPolicy = sync.OnceValues(func() (*PasswordPolicy, error) {
	raw, err := builtinPolicyDocument()
	if err != nil {
		return nil, err
	}
	return ParsePasswordPolicy(raw)
})

// BuiltinPolicyDocument returns the baseline in policy-file form, for an
// operator who wants to extend it with entries of their own.
func BuiltinPolicyDocument() ([]byte, error) {
	raw, err := builtinPolicyDocument()
	return bytes.Clone(raw), err
}

var builtinPolicyDocument = sync.OnceValues(func() ([]byte, error) {
	entries := map[string]bool{}
	admit := func(values ...string) {
		for _, value := range values {
			if length := utf8.RuneCountInString(value); length >= baselineMinimumLength && length <= baselineMaximumLength {
				entries[value] = true
			}
		}
	}
	// The policy matches whole values, so each case form is its own entry.
	capitalized := func(value string) string {
		runes := []rune(value)
		return strings.ToUpper(string(runes[0])) + string(runes[1:])
	}
	spelled := func(value string) {
		admit(value, capitalized(value), strings.ToUpper(value))
	}
	for _, character := range "abcdefghijklmnopqrstuvwxyz0123456789" {
		for length := baselineMinimumLength; length <= 24; length++ {
			admit(strings.Repeat(string(character), length))
		}
	}
	for _, pattern := range baselineRepeats {
		for length := baselineMinimumLength; length <= 30; length++ {
			spelled(repeatTo(pattern, length))
		}
	}
	for _, walk := range baselineWalks {
		runes := []rune(walk)
		for length := baselineMinimumLength; length <= len(runes); length++ {
			spelled(string(runes[:length]))
		}
	}
	for _, short := range baselineShortPasswords {
		spelled(short)
		for length := baselineMinimumLength; length <= 24; length++ {
			spelled(repeatTo(short, length))
			// PasswordPassword: every repeated word capitalized on its own.
			admit(repeatTo(capitalized(short), length))
		}
		// iloveyouiloveyou1: a word typed twice, then one closing mark.
		for _, suffix := range []string{"", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "!", "@", "#", "123", "2024"} {
			doubled := short + short + suffix
			admit(doubled, strings.ToUpper(doubled), capitalized(short)+capitalized(short)+suffix)
		}
		// a123456789123456: a short password followed by a counting run.
		for _, run := range []string{"1234567890", "123456789", "0123456789"} {
			for length := 0; length <= 18; length++ {
				spelled(short + repeatTo(run, length))
			}
		}
		// dragon12345678: a short password stretched to a minimum length.
		for _, suffix := range baselineSuffixes {
			spelled(short + suffix)
		}
	}
	admit(baselineLongPasswords...)
	list := make([]string, 0, len(entries))
	for entry := range entries {
		list = append(list, entry)
	}
	slices.Sort(list)
	return json.Marshal(struct {
		Version int      `json:"version"`
		Source  string   `json:"source"`
		License string   `json:"license"`
		Entries []string `json:"entries"`
	}{1, BuiltinPolicySource, BuiltinPolicyLicense, list})
})

// repeatTo types a pattern over and over until it reaches the wanted length.
func repeatTo(pattern string, length int) string {
	runes := []rune(pattern)
	repeated := make([]rune, 0, length)
	for len(repeated) < length {
		repeated = append(repeated, runes...)
	}
	return string(repeated[:length])
}
