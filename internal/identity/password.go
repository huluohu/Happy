// Package identity contains private account primitives. It does not enroll an
// account or expose a login/administration endpoint.
package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// Blocklist is a trusted, bounded, in-process admission lookup. It must not
// log/transmit its input. Errors fail closed without returning callback detail.
// Enrollment supplies common/compromised and account-specific context checks.
type Blocklist func(normalizedPassword string) (blocked bool, err error)

// New passwords are up to PasswordMaxLength code points long. PasswordMinLength
// is admitted unless a policy sets a longer minimum.
const (
	passwordMinLengthFloor = 8
	PasswordMinLength      = 12
	PasswordMaxLength      = 128
)

type Passwords struct {
	blocklist Blocklist
	minimum   int
}

// Verifier has no exported material accessor or JSON fields. Private identity
// persistence will explicitly encode it; public projections must omit it.
type Verifier struct{ material *verifierMaterial }

// Indirection prevents fmt from recursively expanding material when Verifier is
// nested in a non-interfaceable private field. This is formatting hygiene, not
// protection from unsafe/reflection/debuggers controlling process memory.
type verifierMaterial struct{ encoded string }

func newVerifier(encoded string) Verifier {
	return Verifier{material: &verifierMaterial{encoded: encoded}}
}
func (v Verifier) encoded() string {
	if v.material == nil {
		return ""
	}
	return v.material.encoded
}

func (Verifier) Format(s fmt.State, _ rune) { io.WriteString(s, "[redacted password verifier]") }

const verifierPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"

var passwordBudget = make(chan struct{}, 2)

func NewPasswords(blocklist Blocklist) *Passwords { return &Passwords{blocklist: blocklist} }

// WithMinimum returns a copy that admits passwords of at least minimum code
// points. A value outside 8 to PasswordMaxLength keeps the default.
func (p *Passwords) WithMinimum(minimum int) *Passwords {
	if minimum < passwordMinLengthFloor || minimum > PasswordMaxLength {
		minimum = PasswordMinLength
	}
	return &Passwords{blocklist: p.blocklist, minimum: minimum}
}

func (p *Passwords) shortest() int {
	if p == nil || p.minimum == 0 {
		return PasswordMinLength
	}
	return p.minimum
}

func normalized(password string, admission bool, minimum int) (string, error) {
	if len(password) > 1024 || !utf8.ValidString(password) {
		return "", errors.New("password_invalid")
	}
	value := norm.NFC.String(password)
	length := utf8.RuneCountInString(value)
	if length > PasswordMaxLength || length < 1 || (admission && length < minimum) {
		return "", errors.New("password_invalid")
	}
	return value, nil
}

func acquire() error {
	select {
	case passwordBudget <- struct{}{}:
		return nil
	default:
		return errors.New("password_busy")
	}
}

// ValidateAdmission applies Hash's normalization and configured policy without
// acquiring a derivation slot or creating verifier material.
func (p *Passwords) ValidateAdmission(password string) error {
	value, err := normalized(password, true, p.shortest())
	if err != nil {
		return err
	}
	return p.validatePolicy(value)
}
func (p *Passwords) validatePolicy(value string) error {
	if p == nil || p.blocklist == nil {
		return errors.New("password_policy_unavailable")
	}
	blocked, err := p.blocklist(value)
	if err != nil {
		return errors.New("password_policy_unavailable")
	}
	if blocked {
		return errors.New("password_blocked")
	}
	return nil
}
func (p *Passwords) Hash(password string) (Verifier, error) {
	value, err := normalized(password, true, p.shortest())
	if err != nil {
		return Verifier{}, err
	}
	if p == nil || p.blocklist == nil {
		return Verifier{}, errors.New("password_policy_unavailable")
	}
	if err = acquire(); err != nil {
		return Verifier{}, err
	}
	defer func() { <-passwordBudget }()
	if err = p.validatePolicy(value); err != nil {
		return Verifier{}, err
	}

	salt := make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		return Verifier{}, errors.New("password_entropy_failed")
	}
	key := argon2.IDKey([]byte(value), salt, 2, 19456, 1, 32)
	defer clear(key)
	return newVerifier(verifierPrefix + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify does not reapply enrollment policy to an existing verifier. A login
// caller must still supply generic failures, dummy checks, throttling and live
// account/session checks; this primitive makes no authentication decision.
func (*Passwords) Verify(password string, verifier Verifier) (bool, error) {
	salt, expected, err := parseVerifier(verifier)
	if err != nil {
		return false, err
	}
	defer clear(expected)
	value, err := normalized(password, false, PasswordMinLength)
	if err != nil {
		return false, err
	}
	if err = acquire(); err != nil {
		return false, err
	}
	defer func() { <-passwordBudget }()
	actual := argon2.IDKey([]byte(value), salt, 2, 19456, 1, 32)
	defer clear(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// Only this fixed schema is admitted. Never parse caller-controlled Argon2
// memory/iteration costs and hand them to the allocator.
func parseVerifier(verifier Verifier) ([]byte, []byte, error) {
	value := verifier.encoded()
	if len(value) != len(verifierPrefix)+22+1+43 || !strings.HasPrefix(value, verifierPrefix) {
		return nil, nil, errors.New("password_verifier_invalid")
	}
	parts := strings.Split(value[len(verifierPrefix):], "$")
	if len(parts) != 2 || len(parts[0]) != 22 || len(parts[1]) != 43 {
		return nil, nil, errors.New("password_verifier_invalid")
	}
	encoding := base64.RawStdEncoding.Strict()
	salt, err := encoding.DecodeString(parts[0])
	if err != nil || len(salt) != 16 {
		return nil, nil, errors.New("password_verifier_invalid")
	}
	key, err := encoding.DecodeString(parts[1])
	if err != nil || len(key) != 32 {
		return nil, nil, errors.New("password_verifier_invalid")
	}
	return salt, key, nil
}
