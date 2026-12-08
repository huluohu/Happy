package core

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The CA key is encrypted by an operator passphrase that Happy never stores.
// Decrypting it is only needed to sign, not to run TLS or read status.
type frontendDeviceCADisk struct {
	Root   []byte `json:"root"`
	Salt   []byte `json:"salt"`
	Sealed []byte `json:"sealed"`
}

func (c *frontendDeviceCADisk) UnmarshalJSON(raw []byte) error {
	type disk frontendDeviceCADisk
	if strictObject(raw, map[string]bool{"root": true, "salt": true, "sealed": true}, (*disk)(c)) != nil {
		return fail("frontend_device_state_invalid")
	}
	return nil
}

type FrontendDeviceCAInfo struct {
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
}

func frontendDeviceRoot(der []byte) (*x509.Certificate, error) {
	bad := fail("invalid_input")
	if len(der) == 0 || len(der) > 4096 {
		return nil, bad
	}
	root, err := x509.ParseCertificate(der)
	if err != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		len(root.UnhandledCriticalExtensions) != 0 || !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return nil, bad
	}
	if len(root.ExtKeyUsage)+len(root.UnknownExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range root.ExtKeyUsage {
			allowed = allowed || usage == x509.ExtKeyUsageClientAuth || usage == x509.ExtKeyUsageAny
		}
		if !allowed {
			return nil, bad
		}
	}
	return root, nil
}

func frontendReviewedDeviceRoot(certPEM string, now time.Time) (*x509.Certificate, error) {
	if len(certPEM) > 6144 {
		return nil, fail("invalid_input")
	}
	certs, err := parsePublicCertificates([]byte(certPEM))
	if err != nil || len(certs) != 1 {
		return nil, fail("invalid_input")
	}
	root, err := frontendDeviceRoot(certs[0].Raw)
	if err != nil || now.Before(root.NotBefore) || !now.Add(5*time.Minute).Before(root.NotAfter) {
		return nil, fail("invalid_input")
	}
	return root, nil
}

func frontendDeviceCAInfo(root *x509.Certificate) *FrontendDeviceCAInfo {
	return &FrontendDeviceCAInfo{Fingerprint: certificateHash(root.Raw), Expires: root.NotAfter}
}

func validFrontendDeviceCAPassword(s string) bool {
	return len(s) >= 16 && len(s) <= 96 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func frontendDeviceCACipher(password string, salt []byte) (cipher.AEAD, error) {
	pw := []byte(password)
	defer clear(pw)
	key := argon2.IDKey(pw, salt, 3, 32*1024, 2, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func frontendDeviceCAAAD(epoch string, root []byte) []byte {
	return []byte("happy-device-ca-v1\x00" + epoch + "\x00" + certificateHash(root))
}

func sealFrontendDeviceCA(root *x509.Certificate, certPEM, keyPEM, password, epoch string) (*frontendDeviceCADisk, error) {
	bad := fail("invalid_input")
	if !validFrontendDeviceCAPassword(password) || len(keyPEM) > 6144 {
		return nil, bad
	}
	raw := []byte(keyPEM)
	defer clear(raw)
	trim := bytes.TrimSpace(raw)
	block, rest := pem.Decode(trim)
	if block == nil {
		return nil, bad
	}
	defer clear(block.Bytes)
	typ := block.Type
	if (typ != "PRIVATE KEY" && typ != "EC PRIVATE KEY" && typ != "RSA PRIVATE KEY") ||
		!bytes.HasPrefix(trim, []byte("-----BEGIN "+typ+"-----")) ||
		bytes.Count(trim, []byte("-----BEGIN ")) != 1 || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, bad
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), trim)
	if err != nil || len(pair.Certificate) != 1 || !bytes.Equal(pair.Certificate[0], root.Raw) || !frontendTLSKeyAllowed(pair.PrivateKey) {
		return nil, bad
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, bad
	}
	defer clear(key)
	salt := make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		return nil, fail("storage_failed")
	}
	aead, err := frontendDeviceCACipher(password, salt)
	if err != nil {
		return nil, fail("storage_failed")
	}
	return &frontendDeviceCADisk{Root: root.Raw, Salt: salt, Sealed: aead.Seal(nil, nil, key, frontendDeviceCAAAD(epoch, root.Raw))}, nil
}

func (c *frontendDeviceCADisk) root() (*x509.Certificate, error) {
	if len(c.Salt) != 16 || len(c.Sealed) <= 28 || len(c.Sealed) > 4096 {
		return nil, fail("frontend_device_state_invalid")
	}
	return frontendDeviceRoot(c.Root)
}

func (c *frontendDeviceCADisk) unlock(fingerprint, password, epoch string, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	bad := fail("frontend_device_ca_unlock")
	if c == nil || fingerprint != certificateHash(c.Root) || !validFrontendDeviceCAPassword(password) {
		return nil, nil, bad
	}
	root, err := c.root()
	if err != nil || now.Before(root.NotBefore) || !now.Add(5*time.Minute).Before(root.NotAfter) {
		return nil, nil, bad
	}
	aead, err := frontendDeviceCACipher(password, c.Salt)
	if err != nil {
		return nil, nil, bad
	}
	pk, err := aead.Open(nil, nil, c.Sealed, frontendDeviceCAAAD(epoch, c.Root))
	if err != nil {
		return nil, nil, bad
	}
	defer clear(pk)
	decoded, err := x509.ParsePKCS8PrivateKey(pk)
	if err != nil || !frontendTLSKeyAllowed(decoded) {
		return nil, nil, bad
	}
	key, ok := decoded.(crypto.Signer)
	if !ok {
		return nil, nil, bad
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(spki, root.RawSubjectPublicKeyInfo) {
		return nil, nil, bad
	}
	return root, key, nil
}
