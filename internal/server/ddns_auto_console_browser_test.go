//go:build happy_owned_tls_test

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestDDNSConsoleNativeBrowserOwnedReadOnly(t *testing.T) {
	assets, node, driver, chromium := os.Getenv("HAPPY_DDNS_BROWSER_ASSETS"), os.Getenv("HAPPY_DDNS_BROWSER_NODE"), os.Getenv("HAPPY_DDNS_BROWSER_DRIVER"), os.Getenv("HAPPY_DDNS_BROWSER_BIN")
	if assets == "" || node == "" || driver == "" || chromium == "" {
		t.Skip("owned native browser fixture not selected")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	statePath := filepath.Join(dir, "state.json")
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(statePath, policy)
	if e != nil {
		t.Fatal(e)
	}
	const password = "synthetic independent TLS owner passphrase"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "tls-owner", DisplayName: "Owned DNS fixture"}, password)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		t.Fatal(e)
	}
	local.Close()
	g, e := core.OpenWithOptions(statePath, core.OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	const token = "synthetic-TLS-only-credential"
	zone, record := strings.Repeat("a", 32), strings.Repeat("b", 32)
	var reads, writes atomic.Int32
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			writes.Add(1)
			t.Error("unexpected DNS mutation")
			w.WriteHeader(400)
			return
		}
		if r.Host != "api.cloudflare.com" || r.TLS == nil || r.TLS.ServerName != "api.cloudflare.com" || r.URL.Path != "/client/v4/zones/"+zone+"/dns_records/"+record || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("unexpected route")
			w.WriteHeader(400)
			return
		}
		reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"success":true,"errors":[],"messages":[],"result":{"id":"%s","name":"home.example","type":"A","content":"1.1.1.1","proxied":false,"ttl":300}}`, record)
	}))
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(109), DNSNames: []string{"api.cloudflare.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	provider.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	provider.StartTLS()
	defer provider.Close()
	input := filepath.Join(dir, "credentials")
	raw, _ := json.Marshal(map[string]any{"version": "cloudflare-token-v1", "credentials": []any{map[string]string{"ref": "home", "zoneId": zone, "token": token}}})
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	custody, e := core.LoadOwnedCloudflareDNSCredentialsForTest(input, provider.Listener.Addr().String(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if e != nil {
		t.Fatal(e)
	}
	defer custody.Close()
	if e = g.ConfigureCloudflareDNS(custody); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("tls-owner", password, "isolated-config-seed")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	config, e := g.Preview(p, core.Spec{Kind: "ddns", Name: "home", Enabled: true, CloudflareDNS: &core.CloudflareDNSConfig{Provider: "cloudflare-v1", CredentialRef: "home", ZoneID: zone, RecordID: record, RecordName: "home.example", RecordType: "A", Content: "1.1.1.1"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, config.ID, "configure-owned-zone"); e != nil {
		t.Fatal(e)
	}
	core.ConfigureOwnedDDNSConsoleWitnessForTest(g)
	browser := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	origin := "https://" + browser.Listener.Addr().String()
	app, e := NewWithOrigin(g, "synthetic-bootstrap-unused", origin, os.DirFS(assets))
	if e != nil {
		t.Fatal(e)
	}
	browser.Config.Handler = app
	browser.StartTLS()
	defer browser.Close()
	pin := sha256.Sum256(browser.Certificate().RawSubjectPublicKeyInfo)
	opts, _ := json.Marshal(map[string]string{"origin": origin, "chromium": chromium, "driver": driver, "password": password, "pin": base64.StdEncoding.EncodeToString(pin[:])})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "../../scripts/test-ddns-read-check-browser.mjs")
	cmd.Stdin = bytes.NewReader(opts)
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("native Chromium DDNS: %v\n%s", e, b)
	} else {
		t.Logf("%s", b)
	}
	if reads.Load() != 1 || writes.Load() != 0 {
		t.Fatal("one GET only", reads.Load(), writes.Load())
	}
}
