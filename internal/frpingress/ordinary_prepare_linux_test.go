//go:build linux && !happy_managed_stcp_helper

package frpingress

import (
	"bytes"
	"context"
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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagedPrepareSealsOnlyReviewedTargetWithoutStarting(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name string, data []byte) {
		if e := os.WriteFile(filepath.Join(d, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	token := strings.Repeat("ab", 32)
	write("token", []byte(token))
	pins := []string{pinnedOrdinaryTestExecutable(t)}
	var ca *x509.Certificate
	var signer *ecdsa.PrivateKey
	for i, name := range []string{"ca.crt", "server.crt", "a.crt", "b.crt"} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
		switch i {
		case 0:
			c.IsCA = true
			c.KeyUsage = x509.KeyUsageCertSign
			ca = c
			signer = key
		case 1:
			c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			bytes, e := x509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				t.Fatal(e)
			}
			write("server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: bytes}))
		default:
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, e := x509.CreateCertificate(rand.Reader, c, ca, &key.PublicKey, signer)
		if e != nil {
			t.Fatal(e)
		}
		write(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		sum := sha256.Sum256(der)
		pins = append(pins, hex.EncodeToString(sum[:]))
	}
	ctx := context.Background()
	m, e := OpenManagedSTCPPreparation(ctx, d, strings.Join(pins, ","))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	// Measure this test executable instead of requiring an installed helper.
	m.helperPath, e = os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	q := STCPPrepareRequest{Action: "prepare", First: "app-a", Second: "app-b", Target: "b", Port: 18443}
	invoke := func(session string, in STCPPrepareRequest) STCPPrepareResult {
		return m.Prepare(ctx, "alice", "epoch", session, &in, func() bool { return true })
	}
	// The ordinary binary must never infer a helper from PATH or accept an
	// executable with different bytes, even when all six inputs are valid.
	reviewed := m.helperPath
	m.helperPath = filepath.Join(d, "missing-helper")
	if invoke("s", q).Status != "refused" {
		t.Fatal("missing helper accepted")
	}
	m.helperPath = reviewed
	m.pins[0][0] ^= 1
	if invoke("s", q).Status != "refused" {
		t.Fatal("helper digest mismatch accepted")
	}
	m.pins[0][0] ^= 1
	preview := invoke("s", q)
	if preview.Status != "review" || preview.Target != "b" || len(preview.Digest) != 64 || preview.Pins[4] != pins[4] {
		t.Fatal("missing exact review")
	}
	if _, e = os.Stat(filepath.Join(d, "approved.json")); !os.IsNotExist(e) {
		t.Fatal("preview wrote an approval")
	}
	confirm := q
	confirm.Preview = preview.Preview
	confirm.Confirm = true
	other := confirm
	other.Target = "a"
	if invoke("s", other).Status != "refused" || invoke("changed", confirm).Status != "refused" {
		t.Fatal("approval transferred across services or sessions")
	}
	write("token", []byte(strings.Repeat("cd", 32)))
	if invoke("s", confirm).Status != "refused" {
		t.Fatal("material changed since review")
	}
	preview = invoke("s", q)
	confirm.Preview = preview.Preview
	saved := invoke("s", confirm)
	if saved.Status != "prepared" || saved.Digest != preview.Digest || saved.Preview != "" {
		t.Fatal("no verified output")
	}
	raw, e := os.ReadFile(filepath.Join(d, "approved.json"))
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != preview.Digest {
		t.Fatal("wrong output")
	}
	b, e := parseManagedHelperBoot(bytes.NewReader(raw))
	if e != nil || len(b.Routes) != 2 || b.Retire.Service != b.Routes[1].Service || b.Routes[0].Service == b.Retire.Service || b.Retire.Version != 1 {
		t.Fatal("wrong target")
	}
	if invoke("s", confirm).Status != "refused" {
		t.Fatal("replayed approval")
	}
	for _, name := range []string{ordinaryFile, ordinaryPending, ordinaryLock} {
		if _, e := os.Stat(filepath.Join(d, name)); !os.IsNotExist(e) {
			t.Fatal("preparation activated ledger")
		}
	}
	view, _ := json.Marshal(saved)
	if bytes.Contains(view, []byte(b.Token)) || bytes.Contains(view, []byte("PRIVATE KEY")) {
		t.Fatal("sensitive material returned")
	}
}
