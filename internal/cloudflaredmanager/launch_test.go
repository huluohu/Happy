package cloudflaredmanager

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRestrictedLaunchSealedFilesAndExactArguments(t *testing.T) {
	d := Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	credential := Credential{AccountTag: strings.Repeat("a", 32), TunnelID: d.TunnelID, TunnelSecret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	files, args, e := prepareLaunch(d, credential, launchTestCA(t))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	joined := strings.Join(args, " ")
	if strings.Contains(joined, credential.TunnelSecret) || strings.Contains(joined, credential.AccountTag) {
		t.Fatal("secret in argv")
	}
	expected := "tunnel --config /proc/self/fd/4 --no-autoupdate --cacert /proc/self/fd/6 run --protocol http2 --credentials-file /proc/self/fd/5 " + d.TunnelID
	if joined != expected {
		t.Fatal("open-ended argv", joined)
	}
	for _, f := range files {
		if _, e := f.WriteAt([]byte("x"), 0); e == nil {
			t.Fatal("unsealed inherited content")
		}
		raw, e := io.ReadAll(f)
		if e != nil || len(raw) == 0 {
			t.Fatal("empty inherited content", e)
		}
		clear(raw)
	}
	if strings.Contains(fmt.Sprint(credential), credential.TunnelSecret) {
		t.Fatal("credential formatting leaks")
	}
	credential.TunnelID = "5e222215-c633-4a5e-83e4-a193c639c44f"
	if fs, _, e := prepareLaunch(d, credential, launchTestCA(t)); e == nil {
		for _, f := range fs {
			f.Close()
		}
		t.Fatal("foreign credential accepted")
	}
}

func TestRestrictedStartNeverPromotesOfficialOrInvalidAuthority(t *testing.T) {
	c := &Component{metadata: Metadata{Version: OfficialVersion}}
	if p, e := c.Start(context.Background(), Definition{}, Credential{}, nil); e == nil || p != nil {
		t.Fatal("official component gained live constructor")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, e := c.Start(ctx, Definition{}, Credential{}, nil); e == nil || p != nil {
		t.Fatal("canceled launch admitted")
	}
}
func TestRestrictedLaunchSharesBoundedComponentAdmission(t *testing.T) {
	c := &Component{metadata: Metadata{Modified: true, Version: "2026.11.0-happy-localonly.2", SHA256: "f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec"}, budget: make(chan struct{}, 2)}
	c.budget <- struct{}{}
	c.budget <- struct{}{}
	if _, e := c.Start(context.Background(), Definition{}, Credential{}, nil); e != ErrUnavailable {
		t.Fatalf("filled process budget not rejected before private preparation: %v", e)
	}
}

func launchTestCA(t *testing.T) []byte {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned synthetic CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func TestRestrictedLaunchRequiresExplicitClosedTrust(t *testing.T) {
	d := Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	c := Credential{AccountTag: strings.Repeat("a", 32), TunnelID: d.TunnelID, TunnelSecret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	for _, ca := range [][]byte{nil, []byte("junk"), append(launchTestCA(t), []byte("unparsed trailing garbage")...)} {
		files, _, e := prepareLaunch(d, c, ca)
		if e == nil {
			for _, f := range files {
				f.Close()
			}
			t.Fatal("missing/malformed trust admitted")
		}
	}
}
