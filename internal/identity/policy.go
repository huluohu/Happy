package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"happy.local/happy/internal/jsonbound"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PasswordPolicy is immutable, supplied explicitly by trusted process startup.
// Generic encoders never disclose its entries; provenance is an operator
// declaration, not certification that the dataset is complete or licensed.
type PasswordPolicy struct{ data *passwordPolicyData }
type passwordPolicyData struct {
	info    PasswordPolicyInfo
	entries map[string]bool
	minimum int
}
type PasswordPolicyInfo struct {
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	License     string `json:"license"`
}

func (PasswordPolicy) Format(s fmt.State, _ rune) { io.WriteString(s, "[private password policy]") }
func (p *PasswordPolicy) Info() PasswordPolicyInfo {
	if p == nil || p.data == nil {
		return PasswordPolicyInfo{}
	}
	return p.data.info
}

// EntryCount reports the size of the admitted policy without exposing its entries.
func (p *PasswordPolicy) EntryCount() int {
	if p == nil || p.data == nil {
		return 0
	}
	return len(p.data.entries)
}

// MinimumLength reports the shortest password the policy admits.
func (p *PasswordPolicy) MinimumLength() int {
	if p == nil || p.data == nil || p.data.minimum == 0 {
		return PasswordMinLength
	}
	return p.data.minimum
}

func policyLabel(value string) bool {
	if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 256 {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
func ParsePasswordPolicy(raw []byte) (*PasswordPolicy, error) {
	invalid := func() (*PasswordPolicy, error) { return nil, identityError("password_policy_unavailable") }
	if len(raw) == 0 || len(raw) > 4<<20 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return invalid()
		}
		key, ok := token.(string)
		if !ok {
			return invalid()
		}
		if key != "version" && key != "source" && key != "license" && key != "entries" && key != "minLength" {
			return invalid()
		}
		if _, found := fields[key]; found {
			return invalid()
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return invalid()
		}
		fields[key] = value
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') || len(fields) < 4 || len(fields) > 5 {
		return invalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	var version, minimum int
	var source, license string
	var values []string
	if json.Unmarshal(fields["version"], &version) != nil || version != 1 || json.Unmarshal(fields["source"], &source) != nil || !policyLabel(source) || json.Unmarshal(fields["license"], &license) != nil || !policyLabel(license) || json.Unmarshal(fields["entries"], &values) != nil || len(values) == 0 || len(values) > 50000 {
		return invalid()
	}
	if raw, found := fields["minLength"]; found && (json.Unmarshal(raw, &minimum) != nil || minimum < passwordMinLengthFloor || minimum > PasswordMaxLength) {
		return invalid()
	}
	entries := make(map[string]bool, len(values))
	for i, v := range values {
		if !utf8.ValidString(v) || len(v) > 1024 {
			return invalid()
		}
		normalized := norm.NFC.String(v)
		if utf8.RuneCountInString(normalized) < 1 || utf8.RuneCountInString(normalized) > PasswordMaxLength || entries[normalized] {
			return invalid()
		}
		entries[normalized] = true
		values[i] = normalized
	}
	slices.Sort(values)
	return &PasswordPolicy{data: &passwordPolicyData{info: PasswordPolicyInfo{Fingerprint: policyFingerprint(source, license, values, minimum), Source: source, License: license}, entries: entries, minimum: minimum}}, nil
}

// policyFingerprint identifies a policy by its entries, provenance and minimum,
// so a pending plan can tell when the effective rules changed.
func policyFingerprint(source, license string, values []string, minimum int) string {
	canonical, _ := json.Marshal(struct {
		Version         int
		Source, License string
		Entries         []string
		MinLength       int `json:",omitempty"`
	}{1, source, license, values, minimum})
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:])
}

// WithMinimum returns the same policy with another shortest password length.
// The entries are shared, not copied.
func (p *PasswordPolicy) WithMinimum(minimum int) (*PasswordPolicy, error) {
	if p == nil || p.data == nil || minimum < passwordMinLengthFloor || minimum > PasswordMaxLength {
		return nil, identityError("password_policy_unavailable")
	}
	values := make([]string, 0, len(p.data.entries))
	for entry := range p.data.entries {
		values = append(values, entry)
	}
	slices.Sort(values)
	info := p.data.info
	info.Fingerprint = policyFingerprint(info.Source, info.License, values, minimum)
	return &PasswordPolicy{data: &passwordPolicyData{info: info, entries: p.data.entries, minimum: minimum}}, nil
}

func (p *PasswordPolicy) PasswordsFor(username, displayName string) *Passwords {
	if p == nil || p.data == nil {
		return NewPasswords(nil)
	}
	contexts := []string{strings.ToLower(norm.NFC.String(strings.TrimSpace(username))), strings.ToLower(norm.NFC.String(strings.TrimSpace(displayName)))}
	return NewPasswords(func(password string) (bool, error) {
		if p.data.entries[password] {
			return true, nil
		}
		lower := strings.ToLower(password)
		for _, context := range contexts {
			if utf8.RuneCountInString(context) >= 3 && strings.Contains(lower, context) {
				return true, nil
			}
		}
		return false, nil
	}).WithMinimum(p.data.minimum)
}

// MarshalPrivate is ONLY for private persistence/short-lived sealed handoff.
// The caller owns and should clear the returned buffer. Verifier's ordinary
// JSON/fmt remain redacted. Go-managed strings have best-effort lifetimes.
func (v Verifier) MarshalPrivate() ([]byte, error) {
	salt, key, e := parseVerifier(v)
	clear(salt)
	clear(key)
	if e != nil {
		return nil, e
	}
	return []byte(v.encoded()), nil
}
func ParsePrivateVerifier(raw []byte) (Verifier, error) {
	if len(raw) > 256 || !utf8.Valid(raw) {
		return Verifier{}, identityError("password_verifier_invalid")
	}
	v := newVerifier(string(raw))
	salt, key, e := parseVerifier(v)
	clear(salt)
	clear(key)
	if e != nil {
		return Verifier{}, e
	}
	return v, nil
}
