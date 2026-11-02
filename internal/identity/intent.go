package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

// Binding is immutable private approval metadata, never a public credential or
// JSON DTO. The typed gateway constructs it from live authoritative values.
type Binding struct{ data *bindingData }
type bindingData struct {
	Authority                                   string
	Actor, Session, Epoch                       string
	AuthVersion, IdentityVersion, ConfigVersion uint64
	Operation, Parameters                       string
}

func (Binding) Format(s fmt.State, _ rune)     { io.WriteString(s, "[private intent binding]") }
func (bindingData) Format(s fmt.State, _ rune) { io.WriteString(s, "[private intent binding]") }
func NewBinding(actor, session, epoch string, authVersion, identityVersion, configVersion uint64, operation, parameters string) (Binding, error) {
	value := bindingData{Authority: "account", Actor: actor, Session: session, Epoch: epoch, AuthVersion: authVersion, IdentityVersion: identityVersion, ConfigVersion: configVersion, Operation: operation, Parameters: parameters}
	if !validBinding(&value) {
		return Binding{}, identityError("intent_invalid")
	}
	return Binding{data: &value}, nil
}

// NewLocalBinding represents OS-custody authority with the actual source
// identity version (zero before enrollment). A binding alone proves nothing;
// the private local controller supplies and rechecks the custody generation.
func NewLocalBinding(actor, session, generation string, identityVersion, configVersion uint64, operation, parameters string) (Binding, error) {
	value := bindingData{Authority: "local-custody", Actor: actor, Session: session, Epoch: generation, IdentityVersion: identityVersion, ConfigVersion: configVersion, Operation: operation, Parameters: parameters}
	if !validBinding(&value) {
		return Binding{}, identityError("intent_invalid")
	}
	return Binding{data: &value}, nil
}
func validBinding(value *bindingData) bool {
	if value == nil {
		return false
	}
	switch value.Authority {
	case "account":
		if value.AuthVersion == 0 || value.IdentityVersion == 0 {
			return false
		}
	case "local-custody":
		if value.AuthVersion != 0 || (value.Operation != "identity.local_initialize" && value.Operation != "identity.local_recover" && value.Operation != "identity.local_resume") {
			return false
		}
	default:
		return false
	}
	for _, field := range []struct {
		text string
		max  int
	}{{value.Actor, 256}, {value.Session, 256}, {value.Epoch, 256}, {value.Operation, 64}, {value.Parameters, 1024}} {
		if len(field.text) == 0 || len(field.text) > field.max || !utf8.ValidString(field.text) {
			return false
		}
	}
	return true
}
func bindingDigest(binding Binding) ([32]byte, error) {
	if !validBinding(binding.data) {
		return [32]byte{}, identityError("intent_invalid")
	}
	raw, e := json.Marshal(binding.data)
	if e != nil {
		return [32]byte{}, identityError("intent_invalid")
	}
	defer clear(raw)
	return sha256.Sum256(raw), nil
}

type sealedIntent struct {
	binding           [32]byte
	expires           time.Time
	nonce, ciphertext []byte
}
type intentData struct {
	mu      sync.Mutex
	key     [32]byte
	seals   uint64
	aead    cipher.AEAD
	entries map[string]sealedIntent
	now     func() time.Time
	closed  bool
}

// Intents keeps only encrypted short-lived secret material under a fresh process
// key. It is not a persistent vault, backup/recovery mechanism or protection
// against a process/host administrator. Returned plaintext belongs to the caller.
// Close performs best-effort buffer clearing; Go-managed expanded AES keys are
// garbage-collected and their physical erasure is not guaranteed.
type Intents struct{ data *intentData }

func (*Intents) Format(s fmt.State, _ rune)    { io.WriteString(s, "[private sealed intents]") }
func (*intentData) Format(s fmt.State, _ rune) { io.WriteString(s, "[private sealed intents]") }
func NewIntents(now func() time.Time) (*Intents, error) {
	if now == nil {
		now = time.Now
	}
	data := &intentData{entries: map[string]sealedIntent{}, now: now}
	if _, e := rand.Read(data.key[:]); e != nil {
		return nil, identityError("intent_unavailable")
	}
	block, e := aes.NewCipher(data.key[:])
	if e != nil {
		clear(data.key[:])
		return nil, identityError("intent_unavailable")
	}
	data.aead, e = cipher.NewGCM(block)
	if e != nil {
		clear(data.key[:])
		return nil, identityError("intent_unavailable")
	}
	return &Intents{data: data}, nil
}
func intentAAD(reference string, binding [32]byte, expires time.Time) []byte {
	raw := make([]byte, 40+len(reference))
	copy(raw, binding[:])
	binary.BigEndian.PutUint64(raw[32:40], uint64(expires.UnixNano()))
	copy(raw[40:], reference)
	return raw
}
func clearIntent(value sealedIntent) { clear(value.nonce); clear(value.ciphertext) }
func (d *intentData) purge(now time.Time) {
	for reference, value := range d.entries {
		if !now.Before(value.expires) {
			clearIntent(value)
			delete(d.entries, reference)
		}
	}
}
func (s *Intents) Put(binding Binding, secret []byte) (string, error) {
	if s == nil || s.data == nil {
		return "", identityError("intent_closed")
	}
	if len(secret) < 1 || len(secret) > 2048 {
		return "", identityError("intent_invalid")
	}
	digest, e := bindingDigest(binding)
	if e != nil {
		return "", e
	}
	d := s.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return "", identityError("intent_closed")
	}
	now := d.now()
	d.purge(now)
	// Random96-bit GCM nonces require at most2^32 seals under one key.
	// This lifetime budget never resets when pending entries are removed.
	if d.seals >= 1<<32 {
		return "", identityError("intent_key_exhausted")
	}
	if len(d.entries) >= 64 {
		return "", identityError("intent_capacity")
	}
	var random [32]byte
	reference := ""
	for i := 0; i < 4; i++ {
		if _, e := rand.Read(random[:]); e != nil {
			return "", identityError("intent_unavailable")
		}
		candidate := hex.EncodeToString(random[:])
		if _, exists := d.entries[candidate]; !exists {
			reference = candidate
			break
		}
	}
	clear(random[:])
	if reference == "" {
		return "", identityError("intent_unavailable")
	}
	value := sealedIntent{binding: digest, expires: now.Add(3 * time.Minute), nonce: make([]byte, d.aead.NonceSize())}
	if _, e = rand.Read(value.nonce); e != nil {
		return "", identityError("intent_unavailable")
	}
	d.seals++
	value.ciphertext = d.aead.Seal(nil, value.nonce, secret, intentAAD(reference, digest, value.expires))
	d.entries[reference] = value
	return reference, nil
}
func (s *Intents) Take(reference string, binding Binding) ([]byte, error) {
	if s == nil || s.data == nil {
		return nil, identityError("intent_unavailable")
	}
	digest, e := bindingDigest(binding)
	if e != nil {
		return nil, identityError("intent_unavailable")
	}
	d := s.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, identityError("intent_unavailable")
	}
	d.purge(d.now())
	value, ok := d.entries[reference]
	if !ok || subtle.ConstantTimeCompare(digest[:], value.binding[:]) != 1 {
		return nil, identityError("intent_unavailable")
	}
	// Consumption is atomic even when authenticated bytes were corrupted. A failed
	// binding never consumes another principal's rightful pending material.
	delete(d.entries, reference)
	defer clearIntent(value)
	if len(value.nonce) != d.aead.NonceSize() {
		return nil, identityError("intent_unavailable")
	}
	plain, e := d.aead.Open(nil, value.nonce, value.ciphertext, intentAAD(reference, digest, value.expires))
	if e != nil {
		clear(plain)
		return nil, identityError("intent_unavailable")
	}
	return plain, nil
}
func (s *Intents) Drop(reference string) {
	if s == nil || s.data == nil {
		return
	}
	d := s.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if value, ok := d.entries[reference]; ok {
		clearIntent(value)
		delete(d.entries, reference)
	}
}
func (s *Intents) Close() {
	if s == nil || s.data == nil {
		return
	}
	d := s.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	for reference, value := range d.entries {
		clearIntent(value)
		delete(d.entries, reference)
	}
	clear(d.key[:])
	d.aead = nil
	d.closed = true
}
