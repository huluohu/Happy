//go:build linux

package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

func TestColdSealedRenewalPastIntermediateExpiry(t *testing.T) {
	now := time.Date(2026, time.December, 11, 18, 0, 0, 0, time.UTC)
	const origin = "https://owned.test:16666"
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	makeCert := func(serial int64, common string, ca bool, start, end time.Time, subject *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: common},
			NotBefore: start, NotAfter: end, IsCA: ca, BasicConstraintsValid: true}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign
		} else {
			c.DNSNames = []string{"owned.test"}
			c.KeyUsage = x509.KeyUsageDigitalSignature
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent = c
		}
		raw, err := x509.CreateCertificate(rand.Reader, c, parent, subject.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	start := now.Add(-48 * time.Hour)
	rootKey, oldKey, nextKey, leafKey, otherKey := key(), key(), key(), key(), key()
	root := makeCert(1, "Owned root", true, start, now.Add(240*time.Hour), rootKey, nil, rootKey)
	oldCA := makeCert(2, "Expired intermediate", true, start, now.Add(-time.Hour), oldKey, root, rootKey)
	nextCA := makeCert(3, "New intermediate", true, start, now.Add(72*time.Hour), nextKey, root, rootKey)
	active := makeCert(4, "Old leaf", false, start, now.Add(24*time.Hour), leafKey, oldCA, oldKey)
	next := makeCert(5, "Successor leaf", false, start, now.Add(96*time.Hour), leafKey, nextCA, nextKey)
	future := makeCert(6, "Future old leaf", false, now.Add(time.Hour), now.Add(24*time.Hour), leafKey, oldCA, oldKey)
	other := makeCert(7, "Other root", true, start, now.Add(240*time.Hour), otherKey, nil, otherKey)
	untrusted := makeCert(8, "Other successor", false, start, now.Add(96*time.Hour), leafKey, other, otherKey)
	fingerprint := func(c *x509.Certificate) string {
		sum := sha256.Sum256(c.Raw)
		return hex.EncodeToString(sum[:])
	}
	receipt := func(chain ...*x509.Certificate) acmeissuer.Result {
		out := acmeissuer.Result{Fingerprint: fingerprint(chain[0])}
		for _, c := range chain {
			out.Chain = append(out.Chain, c.Raw)
		}
		return out
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawKey)
	check := func(name string, prior []*x509.Certificate, result acmeissuer.Result, allowExpired, allowed, want bool, publication ...time.Time) {
		t.Run(name, func(t *testing.T) {
			var chain bytes.Buffer
			for _, c := range prior {
				if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
					t.Fatal(err)
				}
			}
			before, err := json.Marshal(map[string]string{"certificatePEM": chain.String(),
				"privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}))})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(before)
			path := filepath.Join(localPrivateDir(t), "active.json")
			if err := os.WriteFile(path, before, 0600); err != nil {
				t.Fatal(err)
			}
			// Advance the clock after approval, not during initial chain checks.
			at := now
			changed, err := stageConfirmedManagementResultWithClock(origin, path, fingerprint(prior[0]), result,
				allowExpired, ordinaryTLSPublication, func(actual [32]byte) bool {
					if len(publication) != 0 {
						at = publication[0]
					}
					return allowed && actual == sha256.Sum256(before)
				},
				func() time.Time { return at })
			if len(publication) != 0 && !want && (err == nil || err.Error() != "tls_deploy_renewal_window_changed") {
				t.Fatalf("expected final publication time refusal, got %v", err)
			}
			after, readErr := os.ReadFile(path)
			defer clear(after)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !want {
				if err == nil || changed || !bytes.Equal(after, before) {
					t.Fatalf("refusal changed active bytes: %v %v", changed, err)
				}
				return
			}
			if err != nil || !changed {
				t.Fatalf("valid sealed successor could not replace expired intermediate: %v %v", changed, err)
			}
			_, storedKey, stored, err := managementTLSMaterial(after, "owned.test")
			defer clear(storedKey)
			if err != nil || len(stored) != 3 || !bytes.Equal(stored[0].Raw, next.Raw) ||
				!bytes.Equal(stored[2].Raw, root.Raw) || !bytes.Equal(storedKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})) {
				t.Fatal("cold recovery changed the pinned trust root, key or exact successor")
			}
		})
	}

	predecessor := []*x509.Certificate{active, oldCA, root}
	valid := receipt(next, nextCA, root)
	check("cold owns sealed successor", predecessor, valid, true, true, true)
	check("last instant before successor issuer expiry", predecessor, valid, true, true, true, nextCA.NotAfter.Add(-time.Nanosecond))
	check("successor issuer expires during approval", predecessor, valid, true, true, false, nextCA.NotAfter)
	check("rollback before predecessor due and issuer expiry", predecessor, valid, true, true, false, oldCA.NotAfter.Add(-time.Second))
	check("rollback to exact predecessor issuer expiry", predecessor, valid, true, true, true, oldCA.NotAfter)
	check("not cold", predecessor, valid, false, true, false)
	check("missing issuance receipt", predecessor, acmeissuer.Result{}, true, true, false)
	check("lost approval", predecessor, valid, true, false, false)
	check("future predecessor", []*x509.Certificate{future, oldCA, root}, valid, true, true, false)
	check("historical chain invalid", []*x509.Certificate{active, oldCA, other}, valid, true, true, false)
	check("different trust", predecessor, receipt(untrusted, other), true, true, false)
}
