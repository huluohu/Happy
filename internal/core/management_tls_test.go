package core

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagementTLSReferenceAndClose(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	raw, _ := json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(key)})
	p, e := parseManagementTLS(raw, "https://business.test:16666", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	cfg := p.TLSConfig()
	if cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal("weak minimum")
	}
	c, e := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "business.test"})
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256([]byte("owned synthetic message"))
	signer := c.PrivateKey.(crypto.Signer)
	if _, e = signer.Sign(rand.Reader, digest[:], crypto.SHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "wrong.test"}); e == nil {
		t.Fatal("wrong SNI")
	}
	p.Close()
	if _, e = signer.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil {
		t.Fatal("signed after Close")
	}
	if _, e = cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "business.test"}); e == nil {
		t.Fatal("certificate after Close")
	}
}
func TestManagementTLSRejectsInvalidIdentityAndInput(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	raw, _ := json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(key)})
	for _, origin := range []string{"http://business.test:16666", "https://wrong.test:16666", "https://business.test", "https://business.test:16666/", "https://BUSINESS.test:16666", "https://user@business.test:16666"} {
		if p, e := parseManagementTLS(raw, origin, time.Now()); e == nil {
			p.Close()
			t.Fatal("accepted", origin)
		}
	}
	if p, e := parseManagementTLS(raw, "https://business.test:16666", time.Now().Add(2*time.Hour)); e == nil {
		p.Close()
		t.Fatal("expired")
	}
	for _, bad := range [][]byte{[]byte(`{}`), append(raw[:len(raw)-1], []byte(`,"extra":true}`)...)} {
		if p, e := parseManagementTLS(bad, "https://business.test:16666", time.Now()); e == nil {
			p.Close()
			t.Fatal("bad input")
		}
	}
}

func TestManagementTLSPrivateInputCustodyAndWrongKey(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	raw, _ := json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(key)})
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "tls.json")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	p, e := LoadManagementTLS(path, "https://business.test:16666")
	if e != nil {
		t.Fatal(e)
	}
	p.Close()
	link := filepath.Join(dir, "link.json")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if p, e = LoadManagementTLS(link, "https://business.test:16666"); e == nil {
		p.Close()
		t.Fatal("symlink")
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if p, e = LoadManagementTLS(path, "https://business.test:16666"); e == nil {
		p.Close()
		t.Fatal("nonprivate")
	}
	_, wrong := frontendSyntheticMaterial(t)
	raw, _ = json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(wrong)})
	if p, e = parseManagementTLS(raw, "https://business.test:16666", time.Now()); e == nil {
		p.Close()
		t.Fatal("mismatched key")
	}
}
