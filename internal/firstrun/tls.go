package firstrun

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"

	"happy.local/happy/internal/managementorigin"
)

const (
	managementCAName       = "Happy management CA"
	managementCALifetime   = 10 * 365 * 24 * time.Hour
	managementLeafLifetime = 825 * 24 * time.Hour
	// Browsers and the health probe may run on a host whose clock differs.
	managementClockSkew = 5 * time.Minute
)

var errOriginInvalid = errors.New("first_run_origin_invalid")

// GenerateManagementTLS creates one private CA and one server certificate for
// the exact management origin, in the two-file form the service and its health
// probe already read. Each call produces independent material.
func GenerateManagementTLS(origin string, now time.Time) (bundle, caPEM []byte, err error) {
	u, e := managementorigin.Parse(origin)
	if e != nil {
		return nil, nil, errOriginInvalid
	}
	host := u.Hostname()
	authorityKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	authoritySerial, leafSerial, e := certificateSerials()
	if e != nil {
		return nil, nil, e
	}
	start := now.Add(-managementClockSkew)
	authorityID, e := keyIdentifier(&authorityKey.PublicKey)
	if e != nil {
		return nil, nil, e
	}
	leafID, e := keyIdentifier(&leafKey.PublicKey)
	if e != nil {
		return nil, nil, e
	}
	authority := &x509.Certificate{SerialNumber: authoritySerial, Subject: pkix.Name{CommonName: managementCAName, Organization: []string{"Happy"}}, NotBefore: start, NotAfter: now.Add(managementCALifetime), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: authorityID, AuthorityKeyId: authorityID}
	authorityDER, e := x509.CreateCertificate(rand.Reader, authority, authority, authorityKey.Public(), authorityKey)
	if e != nil {
		return nil, nil, e
	}
	// The issued CA, not the template, is the leaf's parent: strict validators
	// refuse a leaf whose Authority Key Identifier does not name its CA.
	issued, e := x509.ParseCertificate(authorityDER)
	if e != nil {
		return nil, nil, e
	}
	leaf := &x509.Certificate{SerialNumber: leafSerial, Subject: pkix.Name{CommonName: host}, NotBefore: start, NotAfter: now.Add(managementLeafLifetime), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, SubjectKeyId: leafID}
	if ip := net.ParseIP(host); ip != nil {
		leaf.IPAddresses = []net.IP{ip}
	} else {
		leaf.DNSNames = []string{host}
		// The published name is reachable as 127.0.0.1 through an SSH tunnel too.
		if host == "localhost" {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, issued, leafKey.Public(), authorityKey)
	if e != nil {
		return nil, nil, e
	}
	leafKeyDER, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		return nil, nil, e
	}
	defer clear(leafKeyDER)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER})
	bundle, e = json.Marshal(map[string]string{
		"certificatePEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(caPEM),
		"privateKeyPEM":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})),
	})
	return bundle, caPEM, e
}

// keyIdentifier is the RFC 5280 method 1 identifier: the SHA-1 hash of the
// public key's uncompressed point.
func keyIdentifier(public *ecdsa.PublicKey) ([]byte, error) {
	point, e := public.ECDH()
	if e != nil {
		return nil, e
	}
	sum := sha1.Sum(point.Bytes())
	return sum[:], nil
}

func certificateSerials() (authority, leaf *big.Int, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return nil, nil, err
	}
	raw[0] &= 0x7f
	raw[16] &= 0x7f
	return new(big.Int).SetBytes(raw[:16]), new(big.Int).SetBytes(raw[16:]), nil
}
