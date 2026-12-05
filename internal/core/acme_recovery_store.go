package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const acmeRecoverySealLimit uint64 = 1 << 32
const acmeRecoveryLimit = 1 << 20
const acmeRecoveryFileLimit = 2 << 20

type acmeRecoveryHeader struct {
	Version               int
	Installation, VaultID string
	Binding               ACMEVaultBinding
	Revision              uint64
}
type acmeRecoveryEnvelope struct {
	Header            acmeRecoveryHeader
	Nonce, Ciphertext []byte
}
type acmeRecoveryPayload struct{ Branches map[string][]byte }
type acmeRecoveryJournal struct {
	Version                   int
	Installation, VaultID     string
	Binding                   ACMEVaultBinding
	Phase, Before, After, MAC string
}

// ACMEVaultRecoveryStore is private native storage only. It grants no signing
// permission and reopened enrolled vaults expose only its authenticated reads.
type ACMEVaultRecoveryStore struct {
	vault        *ACMEVault
	binding      ACMEVaultBinding
	installation string
}

func (ACMEVaultRecoveryStore) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME recovery store]")
}
func (ACMEVaultRecoveryStore) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME recovery store]"`), nil
}
func acmeRecoveryToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func acmeRecoveryBranch(s string) bool {
	if len(s) > len("recovery:")+128+1+128 {
		return false
	}
	if acmeRecoveryToken(s) {
		return true
	}
	parts := strings.Split(s, ":")
	return len(parts) == 3 && parts[0] == "recovery" && acmeRecoveryToken(parts[1]) && acmeRecoveryToken(parts[2])
}
func acmeRecoveryHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func acmeRecoveryCanonical(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > acmeRecoveryFileLimit || json.Unmarshal(raw, v) != nil {
		return false
	}
	out, e := json.Marshal(v)
	return e == nil && bytes.Equal(out, raw)
}
func (v *ACMEVault) recoveryKey(purpose string) ([]byte, error) {
	return hkdf.Key(sha256.New, v.master, []byte(v.header.ID), "happy-acme-recovery-v1/"+purpose+"/"+v.header.RecoveryInstallation, 32)
}
func (v *ACMEVault) recoveryAEAD() (cipher.AEAD, error) {
	key, e := v.recoveryKey("encryption")
	if e != nil {
		return nil, e
	}
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func (v *ACMEVault) recoveryJournal(phase string, before, after []byte) ([]byte, error) {
	j := acmeRecoveryJournal{Version: 1, Installation: v.header.RecoveryInstallation, VaultID: v.header.ID, Binding: v.binding, Phase: phase, Before: acmeVaultHash(before), After: acmeVaultHash(after)}
	mac, e := v.recoveryMAC(j)
	if e != nil {
		return nil, e
	}
	j.MAC = mac
	return json.Marshal(j)
}
func (v *ACMEVault) recoveryMAC(j acmeRecoveryJournal) (string, error) {
	key, e := v.recoveryKey("journal-mac")
	if e != nil {
		return "", e
	}
	defer clear(key)
	j.MAC = ""
	raw, _ := json.Marshal(j)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("happy-acme-recovery-journal-v1\x00"))
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil)), nil
}
func (v *ACMEVault) recoveryEncrypt(p acmeRecoveryPayload, revision uint64) ([]byte, error) {
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > acmeRecoveryLimit {
		return nil, fail("acme_recovery_limit")
	}
	defer clear(raw)
	h := acmeRecoveryHeader{1, v.header.RecoveryInstallation, v.header.ID, v.binding, revision}
	aad, _ := json.Marshal(h)
	a, e := v.recoveryAEAD()
	if e != nil {
		return nil, e
	}
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return nil, e
	}
	// The caller holds mu. Count every encryption, not committed revisions:
	// cancellation and failed writes cannot refund random-nonce use. Only the
	// unique fresh enrollment handle can write; every reopen stays read-only.
	if v.recoverySeals >= acmeRecoverySealLimit {
		return nil, fail("acme_recovery_seal_limit")
	}
	v.recoverySeals++
	ciphertext := a.Seal(nil, nonce, raw, aad)
	if e = v.checkpoint("recovery.after-seal"); e != nil {
		return nil, e
	}
	return json.Marshal(acmeRecoveryEnvelope{h, nonce, ciphertext})
}
func (v *ACMEVault) recoveryDecrypt(raw []byte) (acmeRecoveryPayload, uint64, error) {
	var env acmeRecoveryEnvelope
	var p acmeRecoveryPayload
	if !acmeRecoveryCanonical(raw, &env) || env.Header.Version != 1 || env.Header.Installation != v.header.RecoveryInstallation || env.Header.VaultID != v.header.ID || env.Header.Binding != v.binding || env.Header.Revision == 0 {
		return p, 0, fail("acme_recovery_corrupt")
	}
	a, e := v.recoveryAEAD()
	if e != nil || len(env.Nonce) != a.NonceSize() {
		return p, 0, fail("acme_recovery_corrupt")
	}
	aad, _ := json.Marshal(env.Header)
	plain, e := a.Open(nil, env.Nonce, env.Ciphertext, aad)
	if e != nil {
		return p, 0, fail("acme_recovery_corrupt")
	}
	defer clear(plain)
	if len(plain) > acmeRecoveryLimit || !acmeRecoveryCanonical(plain, &p) || p.Branches == nil || len(p.Branches) > 64 {
		return p, 0, fail("acme_recovery_corrupt")
	}
	for k, b := range p.Branches {
		if !acmeRecoveryBranch(k) || len(b) == 0 || len(b) > 256<<10 {
			return p, 0, fail("acme_recovery_corrupt")
		}
	}
	return p, env.Header.Revision, nil
}
func clearACMERecovery(p *acmeRecoveryPayload) {
	for _, b := range p.Branches {
		clear(b)
	}
	p.Branches = nil
}
func (v *ACMEVault) recoveryVerifyJournal(raw, object []byte, phase string) error {
	var j acmeRecoveryJournal
	if !acmeRecoveryCanonical(raw, &j) || j.Version != 1 || j.Installation != v.header.RecoveryInstallation || j.VaultID != v.header.ID || j.Binding != v.binding || j.Phase != phase || !acmeRecoveryHash(j.Before) || j.After != acmeVaultHash(object) {
		return fail("acme_recovery_journal")
	}
	mac, e := v.recoveryMAC(j)
	if e != nil || !hmac.Equal([]byte(mac), []byte(j.MAC)) {
		return fail("acme_recovery_journal")
	}
	return nil
}
func (v *ACMEVault) recoveryRead() (acmeRecoveryPayload, uint64, error) {
	var p acmeRecoveryPayload
	if v.header.RecoveryInstallation == "" {
		return p, 0, fail("acme_recovery_unenrolled")
	}
	raw, e := localRead(v.root, "recovery.json", acmeRecoveryFileLimit)
	if e != nil {
		return p, 0, e
	}
	if len(v.recoveryRaw) > 0 && !bytes.Equal(raw, v.recoveryRaw) {
		return p, 0, fail("acme_recovery_changed")
	}
	journal, e := localRead(v.root, "recovery.journal", 4096)
	if e != nil || v.recoveryVerifyJournal(journal, raw, "committed") != nil {
		return p, 0, fail("acme_recovery_journal")
	}
	return v.recoveryDecrypt(raw)
}
func (v *ACMEVault) recoveryOpenGate() error {
	if v.header.RecoveryInstallation == "" {
		for _, name := range []string{"recovery.json", "recovery.journal"} {
			if _, e := v.root.Lstat(name); !os.IsNotExist(e) {
				return fail("acme_recovery_conflict")
			}
		}
		return nil
	}
	p, _, e := v.recoveryRead()
	clearACMERecovery(&p)
	if e != nil {
		return e
	}
	raw, e := localRead(v.root, "recovery.json", acmeRecoveryFileLimit)
	if e != nil {
		return e
	}
	v.recoveryRaw = raw
	v.recoveryActive = false
	return nil
}

// EnableRecoveryStore is explicit native enrollment, never a preview effect.
// The authenticated key marker is committed first and cannot be downgraded.
func (v *ACMEVault) EnableRecoveryStore(b ACMEVaultBinding, installation string) (*ACMEVaultRecoveryStore, error) {
	if b != v.binding || !acmeRecoveryToken(installation) {
		return nil, fail("acme_recovery_binding")
	}
	if e := v.begin(); e != nil {
		return nil, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.header.RecoveryInstallation != "" {
		return nil, fail("acme_recovery_enrolled")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	if e := v.recoveryOpenGate(); e != nil {
		v.fence()
		return nil, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		return nil, e
	}
	h := v.header
	h.Version = 2
	h.RecoveryInstallation = installation
	h.Revision++
	raw, e := v.encrypt(p, h)
	if e != nil {
		return nil, e
	}
	if e = v.commit(raw); e != nil {
		v.fence()
		return nil, fail("acme_recovery_unknown")
	}
	v.header = h
	if e = v.checkpoint("recovery.enrolled"); e != nil {
		v.fence()
		return nil, fail("acme_recovery_unknown")
	}
	initial, e := v.recoveryEncrypt(acmeRecoveryPayload{Branches: map[string][]byte{}}, 1)
	if e != nil {
		v.fence()
		return nil, e
	}
	if e = v.recoveryCommit(initial); e != nil {
		v.fence()
		return nil, fail("acme_recovery_unknown")
	}
	v.life.Lock()
	closed := v.closed || v.fenced
	v.life.Unlock()
	if closed {
		return nil, fail("acme_recovery_unknown")
	}
	v.recoveryActive = true
	return &ACMEVaultRecoveryStore{v, b, installation}, nil
}

// RecoveryStore returns only the existing authenticated storage capability.
// It does not unlock an enrolled reopened vault or create missing history.
func (v *ACMEVault) RecoveryStore(b ACMEVaultBinding, installation string) (*ACMEVaultRecoveryStore, error) {
	if b != v.binding || !acmeRecoveryToken(installation) {
		return nil, fail("acme_recovery_binding")
	}
	if e := v.begin(); e != nil {
		return nil, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if installation != v.header.RecoveryInstallation {
		return nil, fail("acme_recovery_binding")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	return &ACMEVaultRecoveryStore{v, b, installation}, nil
}
func (s *ACMEVaultRecoveryStore) Load(ctx context.Context, branch string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !acmeRecoveryBranch(branch) {
		return nil, fail("acme_recovery_input")
	}
	v := s.vault
	if e := v.begin(); e != nil {
		return nil, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if s.binding != v.binding || s.installation != v.header.RecoveryInstallation {
		return nil, fail("acme_recovery_binding")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	p, _, e := v.recoveryRead()
	defer clearACMERecovery(&p)
	if e != nil {
		v.fence()
		return nil, e
	}
	v.life.Lock()
	closed := v.closed || v.fenced
	v.life.Unlock()
	if closed || ctx.Err() != nil {
		return nil, fail("acme_recovery_closed")
	}
	return append([]byte(nil), p.Branches[branch]...), nil
}
func (s *ACMEVaultRecoveryStore) CompareAndSwap(ctx context.Context, branch, expected string, next []byte) error {
	return s.compareAndSwap(ctx, branch, expected, next, nil)
}

// nativeRenewalWriteAdmission is never reachable via the generic recovery
// store API. It grants one exact already-reviewed renewal branch, not a
// general vault unlock or permission to rewrite the predecessor.
type nativeRenewalWriteAdmission struct {
	branch string
	seal   restartRenewalSeal
	check  func(context.Context) bool
}

func (a *nativeRenewalWriteAdmission) permits(ctx context.Context, branch string, next []byte) bool {
	if a == nil || a.check == nil || ctx.Err() != nil || branch != a.branch || branch != "restart-renewal-v1-"+a.seal.OriginSHA256 || !a.check(ctx) {
		return false
	}
	var p restartRenewalEnvelope
	return acmeRecoveryCanonical(next, &p) && p.Binding == a.seal && len(p.Records) > 0 && len(p.Records) <= 5
}

// appends verifies the branch's immutable prefix under the vault lock. The
// journal also checks complete ACME phase transitions before reaching here.
func (a *nativeRenewalWriteAdmission) appends(previous, next []byte) bool {
	var newBody, oldBody restartRenewalEnvelope
	if !acmeRecoveryCanonical(next, &newBody) || newBody.Binding != a.seal || len(newBody.Records) == 0 {
		return false
	}
	tail := newBody.Records[len(newBody.Records)-1]
	if tail.ID != a.seal.Approval.ID || tail.Binding != a.seal.Approval.Binding || tail.IntentSHA256 != a.seal.IntentSHA256 {
		return false
	}
	if len(previous) == 0 {
		return len(newBody.Records) == 1 && tail.Phase == "intent" && tail.OrderURL == "" && tail.OrderBinding == "" &&
			tail.RenewalChain == "" && tail.Fingerprint == ""
	}
	if !acmeRecoveryCanonical(previous, &oldBody) || oldBody.Binding != a.seal || len(oldBody.Records) == 0 ||
		len(newBody.Records) != len(oldBody.Records)+1 || tail.Phase == "intent" {
		return false
	}
	switch oldBody.Records[len(oldBody.Records)-1].Phase {
	case "issued", "unknown", "failed":
		return false
	}
	for i, original := range oldBody.Records {
		if newBody.Records[i] != original {
			return false
		}
	}
	return true
}

func (s *ACMEVaultRecoveryStore) compareAndSwap(ctx context.Context, branch, expected string, next []byte, native *nativeRenewalWriteAdmission) error {
	if ctx == nil || ctx.Err() != nil || !acmeRecoveryBranch(branch) || !acmeRecoveryHash(expected) || len(next) == 0 || len(next) > 256<<10 {
		return fail("acme_recovery_input")
	}
	next = append([]byte(nil), next...)
	defer clear(next)
	v := s.vault
	if e := v.begin(); e != nil {
		return e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if s.binding != v.binding || s.installation != v.header.RecoveryInstallation {
		return fail("acme_recovery_binding")
	}
	if (!v.recoveryActive && native == nil) || (native != nil && !native.permits(ctx, branch, next)) {
		return fail("acme_recovery_restart_locked")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return e
	}
	p, revision, e := v.recoveryRead()
	defer clearACMERecovery(&p)
	if e != nil {
		v.fence()
		return e
	}
	if acmeVaultHash(p.Branches[branch]) != expected {
		return fail("acme_recovery_cas_conflict")
	}
	if native != nil && !native.appends(p.Branches[branch], next) {
		return fail("acme_recovery_restart_locked")
	}
	if len(p.Branches) >= 64 && p.Branches[branch] == nil {
		return fail("acme_recovery_limit")
	}
	p.Branches[branch] = next
	if revision == ^uint64(0) {
		return fail("acme_recovery_limit")
	}
	raw, e := v.recoveryEncrypt(p, revision+1)
	if e != nil {
		return e
	}
	if ctx.Err() != nil || native != nil && !native.permits(ctx, branch, next) {
		return fail("acme_recovery_cancelled")
	}
	if e = v.recoveryCommit(raw); e != nil {
		v.fence()
		return fail("acme_recovery_unknown")
	}
	v.life.Lock()
	closed := v.closed || v.fenced
	v.life.Unlock()
	if closed || ctx.Err() != nil {
		v.fence()
		return fail("acme_recovery_unknown")
	}
	return nil
}
func (v *ACMEVault) recoveryPair(next, journal []byte) error {
	if e := v.custody(); e != nil {
		return e
	}
	raw, e := localRead(v.root, "recovery.json", acmeRecoveryFileLimit)
	defer clear(raw)
	if e != nil || !bytes.Equal(raw, next) {
		return fail("acme_recovery_changed")
	}
	j, e := localRead(v.root, "recovery.journal", 4096)
	if e != nil || !bytes.Equal(j, journal) {
		return fail("acme_recovery_changed")
	}
	return nil
}
func (v *ACMEVault) recoveryCommit(next []byte) error {
	pending, e := v.recoveryJournal("pending", v.recoveryRaw, next)
	if e != nil {
		return e
	}
	committed, e := v.recoveryJournal("committed", v.recoveryRaw, next)
	if e != nil {
		return e
	}
	if e = v.atomic("recovery.journal", "recovery-pending", pending); e != nil {
		return e
	}
	if e = v.atomic("recovery.json", "recovery-object", next); e != nil {
		return e
	}
	info, e := v.root.Lstat("recovery.json")
	if e != nil || v.recoveryPair(next, pending) != nil {
		return fail("acme_recovery_changed")
	}
	if e = v.atomic("recovery.journal", "recovery-committed", committed); e != nil {
		return e
	}
	now, e := v.root.Lstat("recovery.json")
	if e != nil || !os.SameFile(info, now) || v.recoveryPair(next, committed) != nil {
		return fail("acme_recovery_changed")
	}
	clear(v.recoveryRaw)
	v.recoveryRaw = append([]byte(nil), next...)
	// This finite acknowledgement observation includes the enrolled key pair,
	// not only the newly committed recovery pair. Callers fence any failure.
	return v.checkStore()
}
