// Package passkey verifies bounded WebAuthn ceremonies. It grants no product
// account/session/approval authority; Gateway must bind its own snapshots and
// persist the returned credential before issuing any session.
package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/net/publicsuffix"
)

var (
	ErrConfig   = errors.New("passkey_config_invalid")
	ErrAttempt  = errors.New("passkey_attempt_invalid")
	ErrProof    = errors.New("passkey_proof_invalid")
	ErrCapacity = errors.New("passkey_capacity")
	ErrClosed   = errors.New("passkey_closed")
)

const MaxResponseBytes = 64 << 10
const attemptTTL = 2 * time.Minute

type Config struct{ Origin, RPID string }

func (c Config) valid() bool {
	if len(c.Origin) > 256 || len(c.RPID) > 253 || c.RPID != strings.ToLower(c.RPID) || strings.HasSuffix(c.RPID, ".") || net.ParseIP(c.RPID) != nil {
		return false
	}
	u, e := url.Parse(c.Origin)
	if e != nil || u.Hostname() != c.RPID || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" || u.RawPath != "" || u.Opaque != "" || u.String() != c.Origin {
		return false
	}
	if u.Scheme != "https" && (u.Scheme != "http" || c.RPID != "localhost") {
		return false
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
			return false
		}
	}
	if u.Host != c.RPID && u.Host != net.JoinHostPort(c.RPID, u.Port()) {
		return false
	}
	if c.RPID == "localhost" {
		return true
	}
	if _, e := publicsuffix.EffectiveTLDPlusOne(c.RPID); e != nil {
		return false
	}
	for _, label := range strings.Split(c.RPID, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r > 127 || !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// User is an owned snapshot; do not construct it from untrusted HTTP fields.
type User struct {
	ID                []byte
	Name, DisplayName string
	Credentials       []webauthn.Credential
}

func (u User) WebAuthnID() []byte                         { return u.ID }
func (u User) WebAuthnName() string                       { return u.Name }
func (u User) WebAuthnDisplayName() string                { return u.DisplayName }
func (u User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }
func cloneUser(u User) (User, error) {
	if len(u.ID) < 16 || len(u.ID) > 64 || len(u.Name) < 1 || len(u.Name) > 48 || !utf8.ValidString(u.Name) || len(u.DisplayName) < 1 || len(u.DisplayName) > 320 || !utf8.ValidString(u.DisplayName) || len(u.Credentials) > 8 {
		return User{}, ErrProof
	}
	raw, e := json.Marshal(u)
	if e != nil || len(raw) > 512<<10 {
		return User{}, ErrProof
	}
	var v User
	if json.Unmarshal(raw, &v) != nil {
		return User{}, ErrProof
	}
	return v, nil
}

type Registration struct {
	ID      string                       `json:"id"`
	Options *protocol.CredentialCreation `json:"options"`
}
type Assertion struct {
	ID      string                        `json:"id"`
	Options *protocol.CredentialAssertion `json:"options"`
}
type attempt struct {
	purpose string
	binding [32]byte
	user    User
	session webauthn.SessionData
	expires time.Time
}
type Manager struct {
	mu        sync.Mutex
	w         *webauthn.WebAuthn
	origin    string
	attempts  map[string]attempt
	now       func() time.Time
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
	active    int
}

func New(c Config) (*Manager, error) {
	if !c.valid() {
		return nil, ErrConfig
	}
	w, e := webauthn.New(&webauthn.Config{RPID: c.RPID, RPDisplayName: "Happy", RPOrigins: []string{c.Origin}, RPAllowCrossOrigin: false, AttestationPreference: protocol.PreferNoAttestation, AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}, Timeouts: webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: attemptTTL}, Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: attemptTTL}}})
	if e != nil {
		return nil, ErrConfig
	}
	return &Manager{w: w, origin: c.Origin, attempts: map[string]attempt{}, now: time.Now}, nil
}
func (m *Manager) Close() {
	m.closeOnce.Do(func() { m.mu.Lock(); m.closed = true; clear(m.attempts); m.mu.Unlock(); m.wg.Wait() })
}
func (m *Manager) prune() {
	for id, a := range m.attempts {
		if !m.now().Before(a.expires) {
			delete(m.attempts, id)
		}
	}
}
func (m *Manager) begin(ctx context.Context, u User, binding, purpose string) (string, attempt, error) {
	if ctx == nil {
		return "", attempt{}, ErrProof
	}
	if e := ctx.Err(); e != nil {
		return "", attempt{}, e
	}
	if len(binding) < 1 || len(binding) > 512 {
		return "", attempt{}, ErrProof
	}
	u, e := cloneUser(u)
	if e != nil {
		return "", attempt{}, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", attempt{}, ErrClosed
	}
	m.prune()
	if len(m.attempts) >= 64 {
		return "", attempt{}, ErrCapacity
	}
	var b [24]byte
	if _, e = rand.Read(b[:]); e != nil {
		return "", attempt{}, ErrProof
	}
	return hex.EncodeToString(b[:]), attempt{purpose: purpose, binding: sha256.Sum256([]byte(binding)), user: u, expires: m.now().Add(attemptTTL)}, nil
}

// store rechecks Close and capacity because option generation occurs unlocked.
func (m *Manager) store(ctx context.Context, id string, a attempt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	m.prune()
	if len(m.attempts) >= 64 {
		return ErrCapacity
	}
	// Library options can share ID/descriptor slices with User and SessionData.
	// Deep-copy both retained graphs before returning caller-owned option DTOs.
	owned, e := cloneUser(a.user)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(a.session)
	if e != nil {
		return ErrProof
	}
	var session webauthn.SessionData
	if json.Unmarshal(raw, &session) != nil {
		return ErrProof
	}
	a.user = owned
	a.session = session
	a.session.Expires = a.expires
	m.attempts[id] = a
	return nil
}
func (m *Manager) BeginRegistration(ctx context.Context, u User, binding string) (Registration, error) {
	id, a, e := m.begin(ctx, u, binding, "register")
	if e != nil {
		return Registration{}, e
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(a.user.Credentials))
	for _, c := range a.user.Credentials {
		exclude = append(exclude, c.Descriptor())
	}
	options, session, e := m.w.BeginRegistration(a.user, webauthn.WithRegistrationOrigin(m.origin), webauthn.WithExclusions(exclude))
	if e != nil {
		return Registration{}, ErrProof
	}
	a.session = *session
	if e = m.store(ctx, id, a); e != nil {
		return Registration{}, e
	}
	return Registration{id, options}, nil
}
func (m *Manager) BeginLogin(ctx context.Context, u User, binding string) (Assertion, error) {
	id, a, e := m.begin(ctx, u, binding, "login")
	if e != nil {
		return Assertion{}, e
	}
	if len(a.user.Credentials) == 0 {
		return Assertion{}, ErrProof
	}
	options, session, e := m.w.BeginLogin(a.user, webauthn.WithLoginOrigin(m.origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if e != nil {
		return Assertion{}, ErrProof
	}
	a.session = *session
	if e = m.store(ctx, id, a); e != nil {
		return Assertion{}, e
	}
	return Assertion{id, options}, nil
}
func (m *Manager) consume(ctx context.Context, id, binding, purpose string) (attempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.attempts[id]
	delete(m.attempts, id)
	if m.closed {
		return attempt{}, ErrClosed
	}
	if ctx == nil {
		return attempt{}, ErrProof
	}
	if e := ctx.Err(); e != nil {
		return attempt{}, e
	}
	h := sha256.Sum256([]byte(binding))
	if !ok || a.purpose != purpose || !m.now().Before(a.expires) || subtle.ConstantTimeCompare(h[:], a.binding[:]) != 1 {
		return attempt{}, ErrAttempt
	}
	if m.active >= 2 {
		return attempt{}, ErrCapacity
	}
	m.active++
	m.wg.Add(1)
	return a, nil
}
func (m *Manager) done() { m.mu.Lock(); m.active--; m.mu.Unlock(); m.wg.Done() }
func (m *Manager) finishLive(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	return nil
}
func (m *Manager) FinishRegistration(ctx context.Context, id, binding string, raw []byte) (*webauthn.Credential, error) {
	a, e := m.consume(ctx, id, binding, "register")
	if e != nil {
		return nil, e
	}
	defer m.done()
	if !validResponse(raw) {
		return nil, ErrProof
	}
	p, e := protocol.ParseCredentialCreationResponseBytes(raw)
	if e != nil {
		return nil, ErrProof
	}
	if !exactClient(p.Raw.AttestationResponse.ClientDataJSON, m.origin) {
		return nil, ErrProof
	}
	credential, e := m.w.CreateCredential(a.user, a.session, p)
	if e != nil || !credential.Flags.UserPresent || !credential.Flags.UserVerified {
		return nil, ErrProof
	}
	for _, c := range a.user.Credentials {
		if bytes.Equal(c.ID, credential.ID) {
			return nil, ErrProof
		}
	}
	if e = m.finishLive(ctx); e != nil {
		return nil, e
	}
	return credential, nil
}
func (m *Manager) FinishLogin(ctx context.Context, id, binding string, raw []byte) (*webauthn.Credential, error) {
	a, e := m.consume(ctx, id, binding, "login")
	if e != nil {
		return nil, e
	}
	defer m.done()
	if !validResponse(raw) {
		return nil, ErrProof
	}
	p, e := protocol.ParseCredentialRequestResponseBytes(raw)
	if e != nil {
		return nil, ErrProof
	}
	if !exactClient(p.Raw.AssertionResponse.ClientDataJSON, m.origin) {
		return nil, ErrProof
	}
	credential, e := m.w.ValidateLogin(a.user, a.session, p)
	if e != nil || !credential.Flags.UserPresent || !credential.Flags.UserVerified || credential.Authenticator.CloneWarning {
		return nil, ErrProof
	}
	if e = m.finishLive(ctx); e != nil {
		return nil, e
	}
	return credential, nil
}

// Cancel never grants authority. Its binding must match the original snapshot.
func (m *Manager) Cancel(id, binding string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.attempts[id]; ok {
		h := sha256.Sum256([]byte(binding))
		if subtle.ConstantTimeCompare(h[:], a.binding[:]) == 1 {
			delete(m.attempts, id)
		}
	}
}
func validResponse(raw []byte) bool {
	if len(raw) < 2 || len(raw) > MaxResponseBytes || !uniqueJSON(raw) {
		return false
	}
	var v map[string]json.RawMessage
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	for k := range v {
		switch k {
		case "id", "rawId", "type", "response", "clientExtensionResults", "authenticatorAttachment":
		default:
			return false
		}
	}
	return true
}
func exactClient(raw []byte, origin string) bool {
	if len(raw) > 4096 || !uniqueJSON(raw) {
		return false
	}
	var c struct {
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	return json.Unmarshal(raw, &c) == nil && c.Origin == origin && !c.CrossOrigin && c.TopOrigin == ""
}

// Duplicate keys at any depth and excessively deep/large JSON are rejected
// before the verifier parses it. No raw payload or library error is logged.
func uniqueJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	tokens := 0
	var walk func(int) bool
	walk = func(depth int) bool {
		tokens++
		if depth > 16 || tokens > 2048 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, e := d.Token()
					s, ok := key.(string)
					if e != nil || !ok || seen[s] {
						return false
					}
					seen[s] = true
					if !walk(depth + 1) {
						return false
					}
				}
				t, e = d.Token()
				return e == nil && t == json.Delim('}')
			case '[':
				for d.More() {
					if !walk(depth + 1) {
						return false
					}
				}
				t, e = d.Token()
				return e == nil && t == json.Delim(']')
			default:
				return false
			}
		}
		return true
	}
	if !walk(0) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}
