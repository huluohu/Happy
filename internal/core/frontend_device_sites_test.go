package core

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestFrontendDeviceSitePolicyUsesOnlyExplicitDevices(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const pw = "Synthetic export pass only"
	const addr = "127.0.0.1:18443"
	a, ap, err := issueFrontendDevice("Tablet", pw, now)
	if err != nil {
		t.Fatal(err)
	}
	b, bp, err := issueFrontendDevice("Phone", pw, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"epoch": "fixture", "revision": 1, "devices": []frontendDeviceRow{a, b},
		"sites": []map[string]any{
			{"host": "one.test", "listen": addr, "deviceIds": []string{a.ID}},
			{"host": "two.test", "listen": addr, "deviceIds": []string{b.ID}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var d frontendDeviceDisk
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("site policies not restored: %v", err)
	}
	v, err := compileFrontendDeviceGate(&d)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		p           []byte
		host, other string
	}{{ap, "one.test", "two.test"}, {bp, "two.test", "one.test"}} {
		_, leaf, chain, err := pkcs12.DecodeChain(entry.p, pw)
		if err != nil {
			t.Fatal(err)
		}
		cs := &tls.ConnectionState{ServerName: entry.host, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, chain[0]}}}
		if !v.allows(entry.host, addr, cs, now) || v.allows(entry.other, addr, cs, now) || v.allows(entry.host, "127.0.0.1:18444", cs, now) || !v.allows("ordinary.test", addr, nil, now) {
			t.Fatal("unexpected host or listener decision")
		}
		cs.ServerName = entry.other
		if v.allows(entry.other, addr, cs, now) {
			t.Fatal("unselected device authorized")
		}
	}
}
