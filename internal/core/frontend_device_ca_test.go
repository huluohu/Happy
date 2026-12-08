package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func deviceCAFixture(t *testing.T, now time.Time) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	meta := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Imported test device issuing CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, meta, meta, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), certificateHash(der)
}

func TestFrontendDeviceImportedCARequiresExactEnrollmentAndUnlock(t *testing.T) {
	g := openTest(t)
	if err := g.installIdentity(fixtureIdentity(t)); err != nil {
		t.Fatal(err)
	}
	p := dockerFreshOwner(t, g)
	now := time.Now().UTC().Truncate(time.Second)
	cert, key, fp := deviceCAFixture(t, now)
	_, mismatched, _ := deviceCAFixture(t, now)
	const unlock = "Synthetic signer unlock passphrase"
	const exported = "Synthetic export package passphrase"
	send := func(data map[string]any) (FrontendDeviceReply, error) {
		raw, _ := json.Marshal(data)
		var cmd FrontendDeviceCommand
		if err := json.Unmarshal(raw, &cmd); err != nil {
			t.Fatal(err)
		}
		return g.SetFrontendDeviceGate(p, cmd)
	}
	preview, err := send(map[string]any{"action": "review-ca", "revision": 0, "certPEM": cert})
	if err != nil || preview.State.Revision != 0 || preview.PFX != "" {
		t.Fatalf("preview failed or wrote state: %v", err)
	}
	input := map[string]any{"action": "import-ca", "revision": 0, "confirm": true, "certPEM": cert, "keyPEM": mismatched, "caFingerprint": fp, "caPassword": unlock}
	if _, err = send(input); err == nil {
		t.Fatal("mismatched CA signing key accepted")
	}
	input["keyPEM"] = key
	input["caFingerprint"] = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err = send(input); err == nil {
		t.Fatal("unreviewed CA accepted")
	}
	input["caFingerprint"] = fp
	saved, err := send(input)
	if err != nil || saved.PFX != "" || saved.State.Revision != 1 {
		t.Fatalf("import not committed atomically: %v", err)
	}
	g.Close()
	g, err = Open(g.path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	p = dockerFreshOwner(t, g)
	issue := map[string]any{"action": "issue", "revision": 1, "confirm": true, "label": "Owned fixture", "caFingerprint": fp, "caPassword": "Synthetic wrong unlock passphrase", "password": exported}
	if wrong, err := send(issue); err == nil || wrong.PFX != "" {
		t.Fatal("wrong unlock exported credentials")
	}
	issue["caPassword"] = unlock
	out, err := send(issue)
	if err != nil || len(out.State.Devices) != 1 {
		t.Fatalf("imported issuer unusable after cold load: %v", err)
	}
	pfx, err := base64.StdEncoding.DecodeString(out.PFX)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, chain, err := pkcs12.DecodeChain(pfx, exported)
	if err != nil || len(chain) != 1 || certificateHash(chain[0].Raw) != fp || leaf.CheckSignatureFrom(chain[0]) != nil || leaf.NotAfter.After(chain[0].NotAfter) {
		t.Fatalf("wrong issuer or lifetime: %v", err)
	}
	if _, ok := g.frontendDeviceRuntime.Load().allowed[certificateHash(leaf.Raw)]; !ok {
		t.Fatal("issued leaf not explicitly enrolled")
	}
	oldID := out.State.Devices[0].ID
	replacement := map[string]any{"action": "reissue", "revision": 2, "confirm": true, "id": oldID, "password": exported}
	if _, err := send(replacement); err == nil {
		t.Fatal("imported device changed issuer without explicit unlock")
	}
	replacement["caFingerprint"], replacement["caPassword"] = fp, unlock
	out, err = send(replacement)
	if err != nil || len(out.State.Devices) != 1 || out.State.Devices[0].ID == oldID || !g.frontendDeviceRuntime.Load().allowed[oldID].IsZero() {
		t.Fatalf("imported CA reissue did not replace only the exact device: %v", err)
	}

	raw, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(key))
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte(unlock)) || bytes.Contains(raw, []byte(exported)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(block.Bytes))) {
		t.Fatal("plaintext secret persisted")
	}
	issued := out.State.Devices[0].ID
	defaultDevice, err := send(map[string]any{"action": "issue", "revision": 3, "confirm": true, "label": "Separate signer", "password": exported})
	if err != nil {
		t.Fatal(err)
	}
	separate := defaultDevice.State.Devices[1].ID
	retire := map[string]any{"action": "retire-ca", "revision": 4, "confirm": true, "caFingerprint": certificateHash([]byte("unreviewed issuer"))}
	if _, err := send(retire); err == nil {
		t.Fatal("retired unreviewed issuer")
	}
	retire["caFingerprint"] = fp
	retired, err := send(retire)
	if err != nil || !retired.State.Devices[0].Revoked || retired.State.Devices[1].Revoked {
		t.Fatalf("retirement did not affect only the imported CA: %v", err)
	}
	active := g.frontendDeviceRuntime.Load()
	if !active.allowed[issued].IsZero() || active.allowed[separate].IsZero() {
		t.Fatal("retirement did not atomically remove issued authorization")
	}
	input["revision"] = 5
	if _, err := send(input); err != nil {
		t.Fatalf("retired signer cannot be replaced: %v", err)
	}
	if !g.frontendDeviceRuntime.Load().allowed[issued].IsZero() {
		t.Fatal("reimport revived previously revoked device")
	}

}
