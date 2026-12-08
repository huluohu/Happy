package core

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// This concrete short-term provider seals imported bytes only in process RAM.
// It does not provide persistent custody, OS-memory secrecy or guaranteed erasure.
// The gateway, not these internal handles, owns authentication and approvals.
type frontendTLSMaterialBinding struct {
	Owner, Certificate string
	Revision           uint64
}
type frontendTLSMaterial struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	SPKI        string    `json:"spki"`
	Expires     time.Time `json:"expires"`
}
type frontendTLSMaterialEntry struct {
	binding  frontendTLSMaterialBinding
	public   frontendTLSMaterial
	chain    [][]byte
	sealed   []byte
	notAfter time.Time
	active   bool
	retired  bool
	locked   bool
}
type frontendTLSProvider struct {
	mu      sync.RWMutex
	key     []byte
	entries map[string]*frontendTLSMaterialEntry
	closed  bool
}

func (*frontendTLSProvider) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[short-term TLS provider redacted]")
}
func (*frontendTLSProvider) MarshalJSON() ([]byte, error) {
	return []byte(`"[short-term TLS provider redacted]"`), nil
}
func (*frontendTLSMaterialEntry) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[sealed TLS material redacted]")
}
func (*frontendTLSMaterialEntry) MarshalJSON() ([]byte, error) {
	return []byte(`"[sealed TLS material redacted]"`), nil
}
func newFrontendTLSProvider() (*frontendTLSProvider, error) {
	p := &frontendTLSProvider{key: make([]byte, 32), entries: map[string]*frontendTLSMaterialEntry{}}
	if _, e := rand.Read(p.key); e != nil {
		return nil, fail("frontend_tls_unavailable")
	}
	return p, nil
}
func frontendTLSCipher(key []byte) (cipher.AEAD, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func frontendTLSAAD(id string, b frontendTLSMaterialBinding, fingerprint string) []byte {
	raw, _ := json.Marshal(struct {
		Purpose, ID, Fingerprint string
		Binding                  frontendTLSMaterialBinding
	}{"happy-ephemeral-frontend-tls-v1", id, fingerprint, b})
	return raw
}
func frontendTLSKeyAllowed(key crypto.PrivateKey) bool {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return k.Curve.Params().BitSize == 256 || k.Curve.Params().BitSize == 384
	case ed25519.PrivateKey:
		return len(k) == ed25519.PrivateKeySize
	case *rsa.PrivateKey:
		return k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && k.Validate() == nil
	}
	return false
}
func (p *frontendTLSProvider) stage(b frontendTLSMaterialBinding, certPEM, keyPEM []byte, now time.Time) (frontendTLSMaterial, error) {
	return p.stageExact(b, certPEM, keyPEM, now, NewID())
}

// stageExact re-seals a separately validated saved grant without exposing a signer key.
func (p *frontendTLSProvider) stageExact(b frontendTLSMaterialBinding, certPEM, keyPEM []byte, now time.Time, id string) (frontendTLSMaterial, error) {
	var out frontendTLSMaterial
	if !frontendHex(id, 24) || len(b.Owner) == 0 || len(b.Owner) > 128 || !namePattern.MatchString(b.Certificate) || b.Revision == 0 || b.Revision > 9007199254740991 || len(certPEM) == 0 || len(certPEM) > 64<<10 || len(keyPEM) == 0 || len(keyPEM) > 4<<10 {
		return out, fail("frontend_tls_material_invalid")
	}
	rawKey := bytes.TrimSpace(keyPEM)
	keyType := ""
	for _, typ := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if bytes.HasPrefix(rawKey, []byte("-----BEGIN "+typ+"-----")) {
			keyType = typ
			break
		}
	}
	if keyType == "" {
		return out, fail("frontend_tls_material_invalid")
	}
	endTag := []byte("-----END " + keyType + "-----")
	end := bytes.Index(rawKey, endTag)
	if end < 0 || bytes.Contains(rawKey[len("-----BEGIN "+keyType+"-----"):end], []byte("-----BEGIN")) || len(bytes.TrimSpace(rawKey[end+len(endTag):])) != 0 {
		return out, fail("frontend_tls_material_invalid")
	}
	block, rest := pem.Decode(rawKey[:end+len(endTag)])
	if block == nil || len(rest) != 0 || len(block.Headers) != 0 || block.Type != keyType {
		return out, fail("frontend_tls_material_invalid")
	}
	parsed, e := parsePublicCertificates(certPEM)
	if e != nil {
		return out, fail("frontend_tls_material_invalid")
	}
	notAfter := parsed[0].NotAfter
	for _, c := range parsed {
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return out, fail("frontend_tls_material_invalid")
		}
		if c.NotAfter.Before(notAfter) {
			notAfter = c.NotAfter
		}
	}
	pair, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 16 || !frontendTLSKeyAllowed(pair.PrivateKey) {
		return out, fail("frontend_tls_material_invalid")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return out, fail("frontend_tls_material_invalid")
	}
	usage := len(leaf.ExtKeyUsage) == 0
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			usage = true
		}
	}
	if !usage {
		return out, fail("frontend_tls_material_invalid")
	}
	raw, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		return out, fail("frontend_tls_material_invalid")
	}
	defer clear(raw)
	fingerprint, spki := sha256.Sum256(leaf.Raw), sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	out = frontendTLSMaterial{ID: id, Fingerprint: hex.EncodeToString(fingerprint[:]), SPKI: hex.EncodeToString(spki[:]), Expires: now.Add(2 * time.Minute).UTC()}
	if notAfter.Before(out.Expires) {
		out.Expires = notAfter.UTC()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return frontendTLSMaterial{}, fail("frontend_tls_locked")
	}
	for id, entry := range p.entries {
		if entry.locked || !now.Before(entry.public.Expires) {
			clear(entry.sealed)
			delete(p.entries, id)
		}
	}
	staged := 0
	for _, entry := range p.entries {
		if !entry.active && !entry.retired {
			staged++
		}
	}
	//16 staged candidates are reserved separately.144 total bounded entries
	// allow current policy records plus transient replacement/retirement overlap.
	if staged >= 16 || len(p.entries) >= 144 || p.entries[id] != nil {
		return frontendTLSMaterial{}, fail("frontend_tls_busy")
	}
	aead, e := frontendTLSCipher(p.key)
	if e != nil {
		return frontendTLSMaterial{}, fail("frontend_tls_unavailable")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return frontendTLSMaterial{}, fail("frontend_tls_unavailable")
	}
	sealed := aead.Seal(nonce, nonce, raw, frontendTLSAAD(out.ID, b, out.Fingerprint+":"+frontendTLSChainDigest(pair.Certificate)))
	chain := make([][]byte, len(pair.Certificate))
	for i, der := range pair.Certificate {
		chain[i] = bytes.Clone(der)
	}
	p.entries[out.ID] = &frontendTLSMaterialEntry{binding: b, public: out, chain: chain, sealed: sealed, notAfter: notAfter}
	return out, nil
}

type frontendTLSMaterialLease struct {
	provider    *frontendTLSProvider
	id          string
	binding     frontendTLSMaterialBinding
	certificate tls.Certificate
	signer      crypto.Signer
	publicDER   []byte
	released    atomic.Bool
}

func (*frontendTLSMaterialLease) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[TLS signer lease redacted]")
}
func (*frontendTLSMaterialLease) MarshalJSON() ([]byte, error) {
	return []byte(`"[TLS signer lease redacted]"`), nil
}
func (p *frontendTLSProvider) acquire(id string, b frontendTLSMaterialBinding, now time.Time) (*frontendTLSMaterialLease, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	entry := p.entries[id]
	if p.closed || entry == nil || entry.locked || entry.binding != b || !now.Before(entry.public.Expires) {
		return nil, fail("frontend_tls_locked")
	}
	if len(entry.chain) == 0 || len(entry.chain) > 8 {
		return nil, fail("frontend_tls_unavailable")
	}
	aead, e := frontendTLSCipher(p.key)
	if e != nil || len(entry.sealed) < aead.NonceSize() {
		return nil, fail("frontend_tls_unavailable")
	}
	n := aead.NonceSize()
	raw, e := aead.Open(nil, entry.sealed[:n], entry.sealed[n:], frontendTLSAAD(id, b, entry.public.Fingerprint+":"+frontendTLSChainDigest(entry.chain)))
	if e != nil {
		return nil, fail("frontend_tls_unavailable")
	}
	defer clear(raw)
	key, e := x509.ParsePKCS8PrivateKey(raw)
	if e != nil || !frontendTLSKeyAllowed(key) {
		return nil, fail("frontend_tls_unavailable")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fail("frontend_tls_unavailable")
	}
	pub, e := x509.MarshalPKIXPublicKey(signer.Public())
	if e != nil {
		return nil, fail("frontend_tls_unavailable")
	}
	leaf, e := x509.ParseCertificate(entry.chain[0])
	if e != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) || certificateHash(leaf.Raw) != entry.public.Fingerprint || certificateHash(leaf.RawSubjectPublicKeyInfo) != entry.public.SPKI {
		return nil, fail("frontend_tls_unavailable")
	}
	lease := &frontendTLSMaterialLease{provider: p, id: id, binding: b, signer: signer, publicDER: pub}
	chain := make([][]byte, len(entry.chain))
	for i, der := range entry.chain {
		chain[i] = bytes.Clone(der)
	}
	lease.certificate = tls.Certificate{Certificate: chain, PrivateKey: frontendTLSGuardSigner{lease}, Leaf: leaf}
	return lease, nil
}
func (l *frontendTLSMaterialLease) checkLocked(now time.Time) error {
	entry := l.provider.entries[l.id]
	if l.released.Load() || l.provider.closed || entry == nil || entry.locked || entry.binding != l.binding || !now.Before(entry.public.Expires) {
		return fail("frontend_tls_locked")
	}
	return nil
}
func (l *frontendTLSMaterialLease) check() error {
	l.provider.mu.RLock()
	defer l.provider.mu.RUnlock()
	return l.checkLocked(time.Now())
}
func (l *frontendTLSMaterialLease) close() {
	l.provider.mu.Lock()
	defer l.provider.mu.Unlock()
	if !l.released.Swap(true) {
		l.signer = nil
		l.certificate.PrivateKey = nil
		clear(l.publicDER)
	}
}

type frontendTLSGuardSigner struct{ lease *frontendTLSMaterialLease }

func (frontendTLSGuardSigner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[guarded TLS signer redacted]")
}
func (frontendTLSGuardSigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[guarded TLS signer redacted]"`), nil
}
func (s frontendTLSGuardSigner) Public() crypto.PublicKey {
	s.lease.provider.mu.RLock()
	defer s.lease.provider.mu.RUnlock()
	if s.lease.checkLocked(time.Now()) != nil {
		return nil
	}
	key, _ := x509.ParsePKIXPublicKey(s.lease.publicDER)
	return key
}
func (s frontendTLSGuardSigner) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	s.lease.provider.mu.RLock()
	defer s.lease.provider.mu.RUnlock()
	if e := s.lease.checkLocked(time.Now()); e != nil {
		return nil, e
	}
	return s.lease.signer.Sign(random, digest, options)
}
func (p *frontendTLSProvider) lock(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	if e == nil {
		return fail("frontend_tls_locked")
	}
	e.locked = true
	clear(e.sealed)
	return nil
}

// retire preserves the five-second maximum in-flight handshake window. Existing
// encrypted connections need no signer. Access expires after six seconds; the
// next staging/close clears the bounded sealed residue (as with staged expiry).
func (p *frontendTLSProvider) retire(id string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry := p.entries[id]; entry != nil && !entry.locked {
		entry.retired = true
		entry.active = false
		deadline := now.Add(6 * time.Second)
		if deadline.Before(entry.public.Expires) {
			entry.public.Expires = deadline.UTC()
		}
	}
}
func (p *frontendTLSProvider) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	clear(p.key)
	for _, e := range p.entries {
		clear(e.sealed)
		e.locked = true
	}
	p.entries = nil
}

// activate extends only a still-valid staged entry after the gateway has bound
// its exact reference in an approved listener policy. It creates no authority.
func (p *frontendTLSProvider) activate(id string, b frontendTLSMaterialBinding, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.entries[id]
	if p.closed || entry == nil || entry.locked || entry.binding != b || !now.Before(entry.public.Expires) || !now.Before(entry.notAfter) {
		return fail("frontend_tls_locked")
	}
	entry.active = true
	entry.public.Expires = entry.notAfter.UTC()
	return nil
}

// referenceCertificate returns only a public chain and an opaque signing path.
// The temporary decoded key is released before the TLS callback returns.
func (p *frontendTLSProvider) referenceCertificate(id string, b frontendTLSMaterialBinding, now time.Time) (*tls.Certificate, error) {
	lease, e := p.acquire(id, b, now)
	if e != nil {
		return nil, e
	}
	defer lease.close()
	certificate := lease.certificate
	certificate.PrivateKey = frontendTLSReferenceSigner{provider: p, id: id, binding: b, publicDER: bytes.Clone(lease.publicDER)}
	return &certificate, nil
}

type frontendTLSReferenceSigner struct {
	provider  *frontendTLSProvider
	id        string
	binding   frontendTLSMaterialBinding
	publicDER []byte
}

func (frontendTLSReferenceSigner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[TLS signing reference redacted]")
}
func (frontendTLSReferenceSigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[TLS signing reference redacted]"`), nil
}
func (s frontendTLSReferenceSigner) Public() crypto.PublicKey {
	key, _ := x509.ParsePKIXPublicKey(s.publicDER)
	return key
}
func (s frontendTLSReferenceSigner) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	lease, e := s.provider.acquire(s.id, s.binding, time.Now())
	if e != nil {
		return nil, e
	}
	defer lease.close()
	return lease.certificate.PrivateKey.(crypto.Signer).Sign(random, digest, options)
}

func frontendTLSChainDigest(chain [][]byte) string {
	hash := sha256.New()
	var size [4]byte
	for _, der := range chain {
		binary.BigEndian.PutUint32(size[:], uint32(len(der)))
		hash.Write(size[:])
		hash.Write(der)
	}
	return hex.EncodeToString(hash.Sum(nil))
}
