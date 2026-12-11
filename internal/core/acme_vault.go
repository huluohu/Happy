package core

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
)

const acmeVaultLimit = 256 << 10

// ACMEVaultBinding is native custody identity, not a management approval token.
type ACMEVaultBinding struct {
	Owner string `json:"owner"`
	Epoch uint64 `json:"epoch"`
}
type ACMEVaultRef struct {
	VaultID  string `json:"vaultId"`
	ID       string `json:"id"`
	Purpose  string `json:"purpose"`
	SPKI     string `json:"spki"`
	Revision uint64 `json:"revision"`
}
type acmeVaultHeader struct {
	Version              int              `json:"version"`
	ID                   string           `json:"id"`
	Binding              ACMEVaultBinding `json:"binding"`
	Revision             uint64           `json:"revision"`
	RecoveryInstallation string           `json:"recoveryInstallation,omitempty"`
}
type acmeVaultEnvelope struct {
	Header     acmeVaultHeader `json:"header"`
	Nonce      []byte          `json:"nonce"`
	Ciphertext []byte          `json:"ciphertext"`
}
type acmeVaultItem struct {
	Ref   ACMEVaultRef `json:"ref"`
	PKCS8 []byte       `json:"pkcs8"`
}
type acmeVaultPayload struct {
	Items []acmeVaultItem `json:"items"`
}
type acmeVaultJournal struct {
	Version int    `json:"version"`
	Phase   string `json:"phase"`
	Before  string `json:"before"`
	After   string `json:"after"`
	MAC     string `json:"mac"`
}
type ACMEVault struct{ *acmeVaultData }
type acmeVaultData struct {
	masterInfo       os.FileInfo
	pins             map[string]os.FileInfo
	pinHashes        map[string]string
	shutdown         sync.Mutex
	life             sync.Mutex
	mu               sync.Mutex
	wg               sync.WaitGroup
	closed, fenced   bool
	root             *os.Root
	directory        *os.File
	dirInfo          os.FileInfo
	lock             *os.File
	path, masterPath string
	master           []byte
	masterHash       [32]byte
	binding          ACMEVaultBinding
	raw              []byte
	header           acmeVaultHeader
	recoveryRaw      []byte
	recoveryActive   bool
	recoverySeals    uint64
	fault            func(string) error
}

func (*acmeVaultData) Format(s fmt.State, _ rune) { io.WriteString(s, "[private ACME vault]") }
func (ACMEVault) Format(s fmt.State, _ rune)      { io.WriteString(s, "[private ACME vault]") }
func (ACMEVault) MarshalJSON() ([]byte, error)    { return []byte(`"[private ACME vault]"`), nil }
func acmeVaultCanonical(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > acmeVaultLimit || json.Unmarshal(raw, v) != nil {
		return false
	}
	canonical, e := json.Marshal(v)
	return e == nil && bytes.Equal(raw, canonical)
}
func acmeVaultMaster(path string) ([]byte, [32]byte, error) {
	var h [32]byte
	raw, e := readLocalPrivateInput(path, 1024)
	if e != nil {
		return nil, h, e
	}
	defer clear(raw)
	var input struct {
		Version int    `json:"version"`
		Key     string `json:"key"`
	}
	if !acmeVaultCanonical(raw, &input) || input.Version != 1 {
		return nil, h, fail("acme_vault_master")
	}
	key, e := base64.RawStdEncoding.Strict().DecodeString(input.Key)
	if e != nil || len(key) != 32 {
		clear(key)
		return nil, h, fail("acme_vault_master")
	}
	h = sha256.Sum256(raw)
	return key, h, nil
}
func CreateACMEVault(path, master string, b ACMEVaultBinding) (*ACMEVault, error) {
	return openACMEVault(path, master, b, true)
}
func OpenACMEVault(path, master string, b ACMEVaultBinding) (*ACMEVault, error) {
	return openACMEVault(path, master, b, false)
}
func openACMEVault(path, master string, b ACMEVaultBinding, create bool) (*ACMEVault, error) {
	return openACMEVaultExpected(path, master, b, create, nil)
}
func openACMEVaultExpected(path, master string, b ACMEVaultBinding, create bool, expected *acmeNativeCustody) (*ACMEVault, error) {
	return openACMEVaultWithLock(path, master, b, create, expected, false)
}

// Outcome inspection needs the same exclusive custody lock, but never writes
// to its file. Linux can take that lock using a read-only descriptor.
func openACMEVaultForOutcome(path, master string, b ACMEVaultBinding) (*ACMEVault, error) {
	return openACMEVaultWithLock(path, master, b, false, nil, true)
}

func openACMEVaultWithLock(path, master string, b ACMEVaultBinding, create bool, expected *acmeNativeCustody, readOnlyLock bool) (*ACMEVault, error) {
	if runtime.GOOS != "linux" || !filepath.IsAbs(path) || filepath.Clean(path) != path || !filepath.IsAbs(master) || filepath.Clean(master) != master || b.Owner == "" || len(b.Owner) > 128 || b.Epoch == 0 {
		return nil, fail("acme_vault_invalid")
	}
	rel, e := filepath.Rel(path, master)
	if e != nil || rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fail("acme_vault_master_not_external")
	}
	masterInfo, e := os.Lstat(master)
	if e != nil {
		return nil, e
	}
	key, mh, e := acmeVaultMaster(master)
	if e != nil {
		return nil, e
	}
	root, e := openLocalPrivateInputRoot(path)
	if e != nil {
		clear(key)
		return nil, e
	}
	d, e := root.Open(".")
	if e != nil {
		root.Close()
		clear(key)
		return nil, e
	}
	di, e := d.Stat()
	if e != nil || !localDescriptorACL(d) {
		d.Close()
		root.Close()
		clear(key)
		return nil, fail("acme_vault_custody")
	}
	// Bind confirmed native custody before even creating the lock file. The
	// existing custody and inode/content pins protect every subsequent write.
	if expected != nil {
		for _, name := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal", acmeNativeReceiptName} {
			_, err := root.Lstat(name)
			if !os.IsNotExist(err) {
				d.Close()
				root.Close()
				clear(key)
				return nil, fail("acme_native_changed")
			}
		}
		actualDir, de := os.Lstat(path)
		actualMaster, me := os.Lstat(master)
		if de != nil || me != nil || !os.SameFile(expected.directory, di) || !os.SameFile(di, actualDir) || !os.SameFile(expected.master, masterInfo) || !os.SameFile(masterInfo, actualMaster) || expected.masterHash != mh {
			d.Close()
			root.Close()
			clear(key)
			return nil, fail("acme_native_changed")
		}
	}
	lock, e := acmeVaultLock(root, create, readOnlyLock)
	if e != nil {
		d.Close()
		root.Close()
		clear(key)
		return nil, e
	}
	v := &ACMEVault{&acmeVaultData{root: root, directory: d, dirInfo: di, lock: lock, path: path, masterPath: master, master: key, masterHash: mh, binding: b, masterInfo: masterInfo, pins: map[string]os.FileInfo{"vault.json": nil, "vault.journal": nil, "recovery.json": nil, "recovery.journal": nil}, pinHashes: map[string]string{}}}
	bad := func(e error) (*ACMEVault, error) { v.Close(); return nil, e }
	if expected != nil && !expected.matches(v) {
		return bad(fail("acme_native_changed"))
	}
	raw, e := localRead(root, "vault.json", acmeVaultLimit)
	if e != nil {
		return bad(e)
	}
	journal, e := localRead(root, "vault.journal", 4096)
	if e != nil {
		return bad(e)
	}
	if create {
		if raw != nil || journal != nil {
			return bad(fail("acme_vault_exists"))
		}
		if e = v.recoveryOpenGate(); e != nil {
			return bad(e)
		}
		v.header = acmeVaultHeader{Version: 1, ID: NewID(), Binding: b}
		raw, e = v.encrypt(acmeVaultPayload{Items: []acmeVaultItem{}}, v.header)
		if e != nil {
			return bad(e)
		}
		if e = v.commit(raw); e != nil {
			return bad(e)
		}
	} else {
		if raw == nil || journal == nil {
			return bad(fail("acme_vault_missing"))
		}
		v.raw = raw
		var env acmeVaultEnvelope
		if !acmeVaultCanonical(raw, &env) || !validACMEVaultHeader(env.Header) || env.Header.Binding != b {
			return bad(fail("acme_vault_binding"))
		}
		v.header = env.Header
		if e = v.verifyJournal(journal); e != nil {
			return bad(e)
		}
		payload, e := v.decrypt()
		clearACMEPayload(&payload)
		if e != nil {
			return bad(e)
		}
	}
	if !create {
		for _, name := range []string{"vault.json", "vault.journal"} {
			info, err := v.root.Lstat(name)
			if err != nil {
				return bad(err)
			}
			v.pins[name] = info
			content, err := localRead(v.root, name, acmeRecoveryFileLimit)
			if err != nil {
				return bad(err)
			}
			v.pinHashes[name] = acmeVaultHash(content)
			clear(content)
		}
		if e = v.recoveryOpenGate(); e != nil {
			return bad(e)
		}
		if v.header.RecoveryInstallation != "" {
			for _, name := range []string{"recovery.json", "recovery.journal"} {
				info, err := v.root.Lstat(name)
				if err != nil {
					return bad(err)
				}
				v.pins[name] = info
				content, err := localRead(v.root, name, acmeRecoveryFileLimit)
				if err != nil {
					return bad(err)
				}
				v.pinHashes[name] = acmeVaultHash(content)
				clear(content)
			}
		}
	}
	if e = v.checkStore(); e != nil {
		return bad(e)
	}
	return v, nil
}
func validACMEVaultHeader(h acmeVaultHeader) bool {
	return h.ID != "" && len(h.ID) <= 128 && (h.Version == 1 && h.RecoveryInstallation == "" || h.Version == 2 && acmeRecoveryToken(h.RecoveryInstallation))
}
func (v *ACMEVault) begin() error {
	v.life.Lock()
	defer v.life.Unlock()
	if v.closed || v.fenced {
		return fail("acme_vault_closed")
	}
	v.wg.Add(1)
	return nil
}
func (v *ACMEVault) fence() { v.life.Lock(); v.fenced = true; v.life.Unlock() }
func (v *ACMEVault) Close() {
	v.shutdown.Lock()
	defer v.shutdown.Unlock()
	v.closeLocked()
}

// shutdown serializes complete Close/Revoke, including joining active operations.
func (v *ACMEVault) closeLocked() {
	v.life.Lock()
	v.closed = true
	v.life.Unlock()
	v.wg.Wait()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.root == nil {
		return
	}
	clear(v.master)
	clear(v.raw)
	clear(v.recoveryRaw)
	v.recoveryActive = false
	v.lock.Close()
	v.directory.Close()
	v.root.Close()
	v.root = nil
}
func (v *ACMEVault) checkpoint(name string) error {
	if v.fault != nil {
		return v.fault(name)
	}
	return nil
}
func (v *ACMEVault) custody() error {
	now, e := os.Lstat(v.path)
	uid, owned := uint64(0), false
	if e == nil {
		uid, owned = localOwner(now)
	}
	fd, se := v.directory.Stat()
	if e != nil || !owned || uid != uint64(os.Geteuid()) || se != nil || !os.SameFile(v.dirInfo, now) || !os.SameFile(v.dirInfo, fd) || now.Mode() != os.ModeDir|0700 || !localDescriptorACL(v.directory) || localCheckAncestry(v.path, false) != nil {
		return fail("acme_vault_custody")
	}
	masterInfo, e := os.Lstat(v.masterPath)
	if e != nil || !os.SameFile(v.masterInfo, masterInfo) {
		return fail("acme_vault_master_changed")
	}
	key, h, e := acmeVaultMaster(v.masterPath)
	clear(key)
	afterMaster, me := os.Lstat(v.masterPath)
	if e != nil || me != nil || !os.SameFile(v.masterInfo, afterMaster) || h != v.masterHash {
		return fail("acme_vault_master_changed")
	}
	lock, e := v.root.Lstat("vault.lock")
	actual, se := v.lock.Stat()
	if e != nil || se != nil || !os.SameFile(lock, actual) || !localPrivateFile(v.lock, actual) {
		return fail("acme_vault_custody")
	}
	return nil
}
func (v *ACMEVault) checkPins() error {
	for name, expected := range v.pins {
		actual, e := v.root.Lstat(name)
		if expected == nil {
			if !os.IsNotExist(e) {
				return fail("acme_vault_changed")
			}
			continue
		}
		if e != nil || !os.SameFile(expected, actual) {
			return fail("acme_vault_changed")
		}
	}
	return nil
}

// A planned rename must not erase an independently changed prior snapshot.
// Absent files are also pinned, so first enrollment cannot silently overwrite
// an unexpected object. Called under mu immediately before each rename.
func (v *ACMEVault) checkPriorFiles() error {
	if e := v.checkPins(); e != nil {
		return e
	}
	for name, expected := range v.pins {
		if expected == nil {
			continue
		}
		raw, e := localRead(v.root, name, acmeRecoveryFileLimit)
		valid := e == nil && acmeVaultHash(raw) == v.pinHashes[name]
		clear(raw)
		if !valid {
			return fail("acme_vault_changed")
		}
	}
	return v.checkPins()
}
func (v *ACMEVault) checkStore() error {
	v.life.Lock()
	stopped := v.closed || v.fenced
	v.life.Unlock()
	if stopped {
		return fail("acme_vault_closed")
	}
	if e := v.checkPins(); e != nil {
		return e
	}
	if e := v.custody(); e != nil {
		return e
	}
	raw, e := localRead(v.root, "vault.json", acmeVaultLimit)
	if e != nil || !bytes.Equal(raw, v.raw) {
		clear(raw)
		return fail("acme_vault_changed")
	}
	clear(raw)
	journal, e := localRead(v.root, "vault.journal", 4096)
	if e != nil {
		return e
	}
	if e = v.verifyJournal(journal); e != nil {
		return e
	}
	if v.header.RecoveryInstallation == "" {
		if e = v.recoveryOpenGate(); e != nil {
			return e
		}
	} else {
		p, _, err := v.recoveryRead()
		clearACMERecovery(&p)
		if err != nil {
			return err
		}
	}
	if e = v.checkPins(); e != nil {
		return e
	}
	return v.custody()
}
func (v *ACMEVault) aead() (cipher.AEAD, error) {
	block, e := aes.NewCipher(v.master)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func (v *ACMEVault) encrypt(p acmeVaultPayload, h acmeVaultHeader) ([]byte, error) {
	plain, e := json.Marshal(p)
	if e != nil {
		return nil, e
	}
	defer clear(plain)
	a, e := v.aead()
	if e != nil {
		return nil, e
	}
	aad, _ := json.Marshal(h)
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return nil, e
	}
	return json.Marshal(acmeVaultEnvelope{Header: h, Nonce: nonce, Ciphertext: a.Seal(nil, nonce, plain, aad)})
}
func clearACMEPayload(p *acmeVaultPayload) {
	for i := range p.Items {
		clear(p.Items[i].PKCS8)
	}
	p.Items = nil
}
func (v *ACMEVault) decrypt() (acmeVaultPayload, error) {
	var env acmeVaultEnvelope
	var p acmeVaultPayload
	if !acmeVaultCanonical(v.raw, &env) || env.Header != v.header || env.Header.Binding != v.binding {
		return p, fail("acme_vault_corrupt")
	}
	a, e := v.aead()
	if e != nil || len(env.Nonce) != a.NonceSize() {
		return p, fail("acme_vault_corrupt")
	}
	aad, _ := json.Marshal(env.Header)
	raw, e := a.Open(nil, env.Nonce, env.Ciphertext, aad)
	if e != nil {
		return p, fail("acme_vault_corrupt")
	}
	defer clear(raw)
	if !acmeVaultCanonical(raw, &p) || len(p.Items) > 32 {
		clearACMEPayload(&p)
		return p, fail("acme_vault_corrupt")
	}
	seen := map[string]bool{}
	for _, item := range p.Items {
		if item.Ref.VaultID != v.header.ID || item.Ref.ID == "" || seen[item.Ref.ID] || item.Ref.Purpose != "account" && item.Ref.Purpose != "leaf" || item.Ref.Revision == 0 || item.Ref.Revision > v.header.Revision || len(item.PKCS8) > 1024 {
			clearACMEPayload(&p)
			return p, fail("acme_vault_corrupt")
		}
		seen[item.Ref.ID] = true
		k, e := x509.ParsePKCS8PrivateKey(item.PKCS8)
		if e != nil {
			return p, fail("acme_vault_corrupt")
		}
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return p, fail("acme_vault_corrupt")
		}
		valid := ec.Curve == elliptic.P256() && acmeVaultSPKI(ec.Public()) == item.Ref.SPKI
		ec.D.SetInt64(0)
		if !valid {
			return p, fail("acme_vault_corrupt")
		}
	}
	return p, nil
}
func acmeVaultSPKI(k crypto.PublicKey) string {
	raw, e := x509.MarshalPKIXPublicKey(k)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// Stage is an explicit native private write. It is NEVER called by preview.
func (v *ACMEVault) Stage(b ACMEVaultBinding, purpose string) (ACMEVaultRef, error) {
	var empty ACMEVaultRef
	if b != v.binding || purpose != "account" && purpose != "leaf" {
		return empty, fail("acme_vault_binding")
	}
	if e := v.begin(); e != nil {
		return empty, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.header.RecoveryInstallation != "" {
		return empty, fail("acme_recovery_restart_locked")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return empty, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil || len(p.Items) >= 32 {
		return empty, fail("acme_vault_limit")
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return empty, e
	}
	defer k.D.SetInt64(0)
	raw, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return empty, e
	}
	defer clear(raw)
	h := v.header
	h.Revision++
	ref := ACMEVaultRef{VaultID: h.ID, ID: NewID(), Purpose: purpose, SPKI: acmeVaultSPKI(k.Public()), Revision: h.Revision}
	p.Items = append(p.Items, acmeVaultItem{Ref: ref, PKCS8: raw})
	next, e := v.encrypt(p, h)
	if e != nil {
		return empty, e
	}
	if e = v.commit(next); e != nil {
		v.fence()
		return empty, fail("acme_vault_unknown")
	}
	v.header = h
	v.life.Lock()
	stopped := v.closed || v.fenced
	v.life.Unlock()
	if stopped {
		return empty, fail("acme_vault_unknown")
	}
	return ref, nil
}

type ACMEVaultSigner struct {
	vault *ACMEVault
	ref   ACMEVaultRef
	pub   []byte
}

func (*ACMEVaultSigner) Format(s fmt.State, _ rune) { io.WriteString(s, "[private ACME vault signer]") }
func (*ACMEVaultSigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME vault signer]"`), nil
}
func (v *ACMEVault) Lease(b ACMEVaultBinding, ref ACMEVaultRef) (*ACMEVaultSigner, error) {
	if b != v.binding {
		return nil, fail("acme_vault_binding")
	}
	if e := v.begin(); e != nil {
		return nil, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.header.RecoveryInstallation != "" {
		return nil, fail("acme_recovery_restart_locked")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		return nil, e
	}
	for _, item := range p.Items {
		if reflect.DeepEqual(item.Ref, ref) {
			k, e := x509.ParsePKCS8PrivateKey(item.PKCS8)
			if e != nil {
				return nil, e
			}
			ec := k.(*ecdsa.PrivateKey)
			pub, err := x509.MarshalPKIXPublicKey(ec.Public())
			ec.D.SetInt64(0)
			if err != nil {
				return nil, err
			}
			if err = v.checkStore(); err != nil {
				v.fence()
				return nil, err
			}
			v.life.Lock()
			defer v.life.Unlock()
			if v.closed || v.fenced {
				return nil, fail("acme_vault_closed")
			}
			return &ACMEVaultSigner{v, ref, pub}, nil
		}
	}
	return nil, fail("acme_vault_reference")
}
func (s *ACMEVaultSigner) Public() crypto.PublicKey {
	pub, _ := x509.ParsePKIXPublicKey(s.pub)
	return pub
}
func (s *ACMEVaultSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, fail("acme_vault_signing_policy")
	}
	v := s.vault
	if e := v.begin(); e != nil {
		return nil, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.header.RecoveryInstallation != "" {
		return nil, fail("acme_recovery_restart_locked")
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		return nil, e
	}
	for _, item := range p.Items {
		if item.Ref == s.ref {
			k, e := x509.ParsePKCS8PrivateKey(item.PKCS8)
			if e != nil {
				return nil, e
			}
			ec := k.(*ecdsa.PrivateKey)
			defer ec.D.SetInt64(0)
			sig, e := ecdsa.SignASN1(rand.Reader, ec, digest)
			if e != nil {
				return nil, e
			}
			if v.checkpoint("sign.after") != nil || v.checkStore() != nil {
				v.fence()
				return nil, fail("acme_vault_custody")
			}
			v.life.Lock()
			stopped := v.closed || v.fenced
			v.life.Unlock()
			if stopped {
				return nil, fail("acme_vault_closed")
			}
			return sig, nil
		}
	}
	return nil, fail("acme_vault_reference")
}
func (v *ACMEVault) Revoke() error {
	v.shutdown.Lock()
	defer v.shutdown.Unlock()
	v.life.Lock()
	v.closed = true
	v.life.Unlock()
	v.wg.Wait()
	v.mu.Lock()
	if v.root == nil {
		v.mu.Unlock()
		return fail("acme_vault_closed")
	}
	e := v.custody()
	if e == nil {
		e = v.writeJournal("revoked", v.raw, v.raw)
	}
	v.mu.Unlock()
	v.closeLocked()
	if e != nil {
		return fail("acme_vault_unknown")
	}
	return nil
}
func acmeVaultHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func (v *ACMEVault) journalMAC(j acmeVaultJournal) string {
	j.MAC = ""
	raw, _ := json.Marshal(j)
	m := hmac.New(sha256.New, v.master)
	m.Write([]byte("happy-acme-vault-journal-v1\x00"))
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil))
}
func (v *ACMEVault) verifyJournal(raw []byte) error {
	var j acmeVaultJournal
	if !acmeVaultCanonical(raw, &j) || j.Version != 1 || !hmac.Equal([]byte(j.MAC), []byte(v.journalMAC(j))) || j.Phase != "committed" || j.After != acmeVaultHash(v.raw) {
		return fail("acme_vault_recovery_required")
	}
	return nil
}
func (v *ACMEVault) writeJournal(phase string, before, after []byte) error {
	j := acmeVaultJournal{Version: 1, Phase: phase, Before: acmeVaultHash(before), After: acmeVaultHash(after)}
	j.MAC = v.journalMAC(j)
	raw, _ := json.Marshal(j)
	return v.atomic("vault.journal", phase, raw)
}
func (v *ACMEVault) commit(raw []byte) error {
	if len(raw) > acmeVaultLimit {
		return fail("acme_vault_limit")
	}
	if e := v.custody(); e != nil {
		return e
	}
	if e := v.writeJournal("pending", v.raw, raw); e != nil {
		return e
	}
	if e := v.atomic("vault.json", "object", raw); e != nil {
		return e
	}
	if e := v.writeJournal("committed", v.raw, raw); e != nil {
		return e
	}
	clear(v.raw)
	v.raw = append([]byte(nil), raw...)
	return v.checkStore()
}
func (v *ACMEVault) atomic(name, stage string, raw []byte) error {
	if name != "vault.json" && name != "vault.journal" && name != "recovery.json" && name != "recovery.journal" {
		return fail("acme_vault_path")
	}
	temp := ".acme-" + NewID()
	f, e := v.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer v.root.Remove(temp)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !localPrivateFile(f, st) {
		return fail("acme_vault_custody")
	}
	if e = v.checkpoint(stage + ".created"); e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = v.checkpoint(stage + ".before-file-sync"); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = v.checkpoint(stage + ".before-rename"); e != nil {
		return e
	}
	if e = v.custody(); e != nil {
		return e
	}
	if e = v.checkPriorFiles(); e != nil {
		return e
	}
	if e = v.root.Rename(temp, name); e != nil {
		return e
	}
	// The owned rename is now visible. Keep the expected phase snapshot for
	// subsequent native writes; final ACK still checks this exact inode/bytes.
	v.pins[name] = st
	v.pinHashes[name] = acmeVaultHash(raw)
	if e = v.checkpoint(stage + ".after-rename"); e != nil {
		return e
	}
	if e = v.checkpoint(stage + ".before-directory-sync"); e != nil {
		return e
	}
	if e = v.directory.Sync(); e != nil {
		return e
	}
	if e = v.checkpoint(stage + ".after-directory-sync"); e != nil {
		return e
	}
	if e = v.custody(); e != nil {
		return e
	}
	named, e := v.root.Lstat(name)
	if e != nil || !os.SameFile(st, named) {
		return fail("acme_vault_changed")
	}
	limit := acmeVaultLimit
	if strings.HasPrefix(name, "recovery.") {
		limit = acmeRecoveryFileLimit
	}
	actual, e := localRead(v.root, name, limit)
	defer clear(actual)
	if e != nil || !bytes.Equal(actual, raw) {
		return fail("acme_vault_changed")
	}
	named, e = v.root.Lstat(name)
	if e != nil || !os.SameFile(st, named) {
		return fail("acme_vault_changed")
	}
	return nil
}
