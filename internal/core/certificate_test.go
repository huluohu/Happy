package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// Project-authored throwaway keys/certificates; no actual credentials or trust changes.
func certificateFixture(t testing.TB, parentExpired bool, parentCA ...bool) (leaf, root, key []byte, now time.Time) {
	t.Helper()
	now = time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Happy synthetic CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if len(parentCA) > 0 {
		ca.IsCA = parentCA[0]
	}
	if parentExpired {
		ca.NotAfter = now.Add(-time.Second)
	}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if e != nil {
		t.Fatal(e)
	}
	root = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	issuer, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pub2, priv2, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Happy synthetic leaf"}, DNSNames: []string{"example.test", "*.wild.example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e = x509.CreateCertificate(rand.Reader, c, issuer, pub2, priv)
	if e != nil {
		t.Fatal(e)
	}
	leaf = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, e := x509.MarshalPKCS8PrivateKey(priv2)
	if e != nil {
		t.Fatal(e)
	}
	key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return
}

func TestCertificateInspectionTruthfulMetadataAndHostname(t *testing.T) {
	leaf, root, _, now := certificateFixture(t, false)
	chain := append(append([]byte{}, leaf...), root...)
	for _, host := range []string{"example.test", "EXAMPLE.TEST", "a.wild.example.test", "192.0.2.1", "2001:db8::1"} {
		r, e := inspectPublicCertificates(chain, host, now)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(chain)
		if r.SHA256 != hex.EncodeToString(h[:]) || r.HostnameStatus != "matched" || !r.CurrentlyValid || r.ChainStatus != "linked" || len(r.Certificates) != 2 || !r.ObservedAt.Equal(now) {
			t.Fatalf("%s: %+v", host, r)
		}
		if r.Trust != "not_checked" || r.Revocation != "not_checked" || r.KeyPossession != "not_checked" || r.Deployment != "not_configured" {
			t.Fatal("invented trust/deployment", r)
		}
		if r.Certificates[0].Serial != "2" || r.Certificates[0].Subject != "CN=Happy synthetic leaf" || len(r.Certificates[0].SHA256) != 64 || len(r.Certificates[0].IPAddresses) != 2 {
			t.Fatal(r)
		}
		encoded, _ := json.Marshal(r)
		if bytes.Contains(encoded, leaf) || bytes.Contains(encoded, []byte("BEGIN CERTIFICATE")) {
			t.Fatal("raw input leaked")
		}
	}
	r, e := inspectPublicCertificates(leaf, "other.test", now)
	if e != nil || r.HostnameStatus != "mismatch" || r.ChainStatus != "incomplete" {
		t.Fatal(r, e)
	}
	r, e = inspectPublicCertificates(root, "", now)
	if e != nil || r.HostnameStatus != "not_checked" || r.ChainStatus != "self_signed" {
		t.Fatal(r, e)
	}
}

func TestCertificateInspectionAllChainTimesAndBoundaries(t *testing.T) {
	leaf, root, _, now := certificateFixture(t, true)
	r, e := inspectPublicCertificates(append(leaf, root...), "example.test", now)
	if e != nil || r.CurrentlyValid || r.Certificates[0].TimeStatus != "valid" || r.Certificates[1].TimeStatus != "expired" {
		t.Fatal(r, e)
	}
	leaf, root, _, now = certificateFixture(t, false)
	for _, tc := range []struct {
		at     time.Time
		status string
	}{{now.Add(-time.Minute), "valid"}, {now.Add(time.Minute), "valid"}, {now.Add(-time.Minute - time.Nanosecond), "not_yet_valid"}, {now.Add(time.Minute + time.Nanosecond), "expired"}} {
		r, e := inspectPublicCertificates(append(append([]byte{}, leaf...), root...), "", tc.at)
		if e != nil || r.Certificates[0].TimeStatus != tc.status || r.CurrentlyValid != (tc.status == "valid") {
			t.Fatal(r, e, tc)
		}
	}
}

func TestCertificateStrictPEMChainAndHostnameLimits(t *testing.T) {
	leaf, root, key, now := certificateFixture(t, false)
	bad := [][]byte{nil, []byte("text"), key, append(append([]byte{}, leaf...), key...), append([]byte("text\n"), leaf...), append(append([]byte{}, leaf...), []byte("trailing")...), append([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"), leaf...), append(append([]byte{}, leaf...), leaf...), append(append([]byte{}, root...), leaf...), []byte(strings.Repeat("x", 65537)), []byte(strings.Replace(string(leaf), "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1))}
	for i, data := range bad {
		if _, e := inspectPublicCertificates(data, "", now); e == nil {
			t.Fatal("accepted", i)
		}
	}
	for _, host := range []string{"https://example.test", "example.test:443", "*.example.test", " example.test", "example.test ", "a..test", "-a.test", "a_.test", "a-.test", "é.test", "[2001:db8::1]", "fe80::1%en0", strings.Repeat("a", 64) + ".test", strings.Repeat("a.", 128) + "test"} {
		if _, e := inspectPublicCertificates(leaf, host, now); e == nil {
			t.Fatal("accepted hostname", host)
		}
	}
	if _, e := inspectPublicCertificates(append([]byte(" \r\n\t"), leaf...), "", now); e != nil {
		t.Fatal(e)
	}
}

func TestCertificateGatewayReadAdmissionAndNoMutation(t *testing.T) {
	g := openTest(t)
	leaf, root, key, now := certificateFixture(t, false)
	g.now = func() time.Time { return now }
	before, _ := g.Snapshot(owner)
	viewer := owner
	viewer.Role = "viewer"
	viewer.Scoped = true
	viewer.ServiceNames = map[string]bool{}
	if _, e := g.InspectPublicCertificate(viewer, append(leaf, root...), "example.test"); e != nil {
		t.Fatal(e)
	}
	if _, e := g.InspectPublicCertificate(Principal{}, key, ""); e == nil {
		t.Fatal("anonymous inspection")
	}
	_, e := g.InspectPublicCertificate(owner, key, "")
	code(t, e, "certificate_invalid")
	g.certificateBudget <- struct{}{}
	g.certificateBudget <- struct{}{}
	_, e = g.InspectPublicCertificate(owner, leaf, "")
	code(t, e, "certificate_busy")
	<-g.certificateBudget
	<-g.certificateBudget
	after, _ := g.Snapshot(owner)
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) || len(g.plans) != 0 {
		t.Fatal("read mutated state")
	}
	g.state.WriteBlocked = true
	_, e = g.InspectPublicCertificate(owner, leaf, "")
	code(t, e, "recovery_required")
	g.Close()
	_, e = g.InspectPublicCertificate(owner, leaf, "")
	code(t, e, "closed")
}

func TestCertificateRejectsNestedSkippedBlocksBadSignaturesAndLimits(t *testing.T) {
	leaf, root, _, now := certificateFixture(t, false)
	for _, prefix := range []string{"-----BEGIN CERTIFICATE-----\ninvalid\n", "-----BEGIN CERTIFICATE-----bad\n"} {
		_, e := inspectPublicCertificates(append([]byte(prefix), leaf...), "", now)
		code(t, e, "certificate_invalid")
	}
	block, _ := pem.Decode(root)
	block.Bytes[len(block.Bytes)-1] ^= 1
	_, e := inspectPublicCertificates(pem.EncodeToMemory(block), "", now)
	code(t, e, "certificate_chain")
	leaf, root, _, _ = certificateFixture(t, false, false)
	_, e = inspectPublicCertificates(append(leaf, root...), "", now)
	code(t, e, "certificate_chain")
	_, e = inspectPublicCertificates(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: make([]byte, 16385)}), "", now)
	code(t, e, "certificate_limit")
	var many []byte
	for i := 0; i < 9; i++ {
		_, root, _, _ = certificateFixture(t, false)
		many = append(many, root...)
	}
	_, e = inspectPublicCertificates(many, "", now)
	code(t, e, "certificate_limit")
}

func TestCertificateRejectsInvisibleIdentityFormatting(t *testing.T) {
	_, _, _, now := certificateFixture(t, false)
	for _, name := range []string{"Happy\u202eexample", "Happy\u2066example\u2069", "Happy\u200bexample"} {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		der, e := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = inspectPublicCertificates(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "", now); e == nil {
			t.Fatalf("accepted invisible subject/issuer formatting: %q", name)
		}
	}
}

func FuzzCertificateInspection(f *testing.F) {
	leaf, root, key, now := certificateFixture(f, false)
	f.Add(leaf, "example.test")
	f.Add(append(leaf, root...), "")
	f.Add(key, "")
	der, _ := pem.Decode(leaf)
	f.Add(der.Bytes, "example.test")
	private, _ := pem.Decode(key)
	f.Add(private.Bytes, "")
	f.Add([]byte("bad"), "bad host")
	f.Fuzz(func(t *testing.T, data []byte, hostname string) {
		r, e := inspectPublicCertificates(data, hostname, now)
		if e == nil && (len(r.Certificates) < 1 || len(r.Certificates) > 8 || r.Trust != "not_checked") {
			t.Fatal(r)
		}
		if material, err := publicDERPEM(data); err == nil {
			r, err := inspectPublicCertificates(material, hostname, now)
			if err == nil && (len(r.Certificates) != 1 || r.Certificates[0].SHA256 != certificateHash(data) || r.SHA256 != certificateHash(material) || r.Trust != "not_checked") {
				t.Fatal("DER identity changed", r)
			}
		}
	})
}

func TestCertificateRenewalWindowUsesLeafLifetime(t *testing.T) {
	leaf, root, _, now := certificateFixture(t, false)
	want := now.Add(20 * time.Second)
	for _, tc := range []struct {
		at    time.Time
		state string
	}{
		{want.Add(-time.Nanosecond), "upcoming"}, {want, "due"},
		{now.Add(time.Minute), "due"}, {now.Add(time.Minute + time.Nanosecond), "expired"},
	} {
		report, err := inspectPublicCertificates(append(append([]byte{}, leaf...), root...), "", tc.at)
		if err != nil {
			t.Fatal(err)
		}
		// Assert the wire shape without coupling this regression to Go's representation.
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			RenewalWindow *struct {
				StartsAt time.Time
				Status   string
			}
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.RenewalWindow == nil || !parsed.RenewalWindow.StartsAt.Equal(want) || parsed.RenewalWindow.Status != tc.state {
			t.Fatalf("at %v expected %v/%s; got %+v", tc.at, want, tc.state, parsed.RenewalWindow)
		}
	}
	for _, data := range [][]byte{root, leaf} {
		at := now
		if bytes.Equal(data, leaf) {
			at = now.Add(-2 * time.Minute)
		}
		report, err := inspectPublicCertificates(data, "", at)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("renewalWindow")) {
			t.Fatal("ineligible reminder", string(raw))
		}
	}
}
