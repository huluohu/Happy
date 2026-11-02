package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func frontendSyntheticMaterial(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "business.test"}, DNSNames: []string{"business.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}
func TestFrontendProtectedMaterialSealsPairsAndLocks(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	provider, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	defer provider.close()
	binding := frontendTLSMaterialBinding{Owner: "synthetic-owner", Certificate: "test-cert", Revision: 1}
	material, e := provider.stage(binding, cert, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(provider)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, key) || bytes.Contains(raw, []byte(material.ID)) {
		t.Fatal("provider diagnostics leaked material")
	}
	lease, e := provider.acquire(material.ID, binding, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if lease.certificate.PrivateKey == nil || len(lease.certificate.Certificate) != 1 {
		t.Fatal("no real signer/chain")
	}
	if e = provider.lock(material.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = provider.acquire(material.ID, binding, time.Now()); e == nil {
		t.Fatal("locked material available")
	}
	if e = lease.check(); e == nil {
		t.Fatal("old lease authorized signing after lock")
	}
	lease.close()
}
func TestFrontendProtectedMaterialRefusesMismatchTamperAndWrongBinding(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	_, foreign := frontendSyntheticMaterial(t)
	p, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	b := frontendTLSMaterialBinding{Owner: "synthetic-owner", Certificate: "test-cert", Revision: 1}
	if _, e = p.stage(b, cert, foreign, time.Now()); e == nil {
		t.Fatal("key mismatch accepted")
	}
	material, e := p.stage(b, cert, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	wrong := b
	wrong.Owner = "another-owner"
	if _, e = p.acquire(material.ID, wrong, time.Now()); e == nil {
		t.Fatal("foreign binding accepted")
	}
	p.mu.Lock()
	p.entries[material.ID].sealed[0] ^= 1
	p.mu.Unlock()
	if _, e = p.acquire(material.ID, b, time.Now()); e == nil {
		t.Fatal("tampered sealed key accepted")
	}
}

func TestFrontendProtectedMaterialStrictInputAndActiveLifetime(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	p, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	b := frontendTLSMaterialBinding{Owner: "synthetic-owner", Certificate: "test-cert", Revision: 1}
	for _, bad := range [][]byte{append(bytes.Clone(key), key...), append([]byte("-----BEGIN PRIVATE KEY-----\nnot valid base64!\n-----END PRIVATE KEY-----\n"), key...), append([]byte("ignored preamble\n"), key...), append(bytes.Clone(key), []byte("ignored trailing")...)} {
		if _, e = p.stage(b, cert, bad, time.Now()); e == nil {
			t.Fatal("extra material accepted")
		}
	}
	now := time.Now()
	m, e := p.stage(b, cert, key, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.acquire(m.ID, b, now.Add(3*time.Minute)); e == nil {
		t.Fatal("expired staging accepted")
	}
	if e = p.activate(m.ID, b, now); e != nil {
		t.Fatal(e)
	}
	lease, e := p.acquire(m.ID, b, now.Add(3*time.Minute))
	if e != nil {
		t.Fatal("active key retained staged TTL", e)
	}
	defer lease.close()
}
