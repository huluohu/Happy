package core

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestFrontendDeviceGateExportsOnlyBoundIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pw := "Isolated-device-pass-739"
	row, pfx, err := issueFrontendDevice("fixture-device", pw, now)
	if err != nil {
		t.Fatal(err)
	}
	key, cert, chain, err := pkcs12.DecodeChain(pfx, pw)
	if err != nil || key == nil || len(chain) != 1 || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("invalid package: %v", err)
	}
	d := &frontendDeviceDisk{Revision: 1, Host: "owned.test", Listen: "127.0.0.1:18080", Devices: []frontendDeviceRow{row}}
	current, err := compileFrontendDeviceGate(d)
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{ServerName: "owned.test", PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert, chain[0]}}}
	for _, x := range []struct {
		host, listen string
		tls          *tls.ConnectionState
		want         bool
	}{
		{"owned.test", d.Listen, state, true},
		{"owned.test", d.Listen, nil, false},
		{"owned.test", "127.0.0.1:18081", state, false},
		{"edge.owned.test", d.Listen, nil, true},
	} {
		if current.allows(x.host, x.listen, x.tls, now) != x.want {
			t.Fatalf("wrong gate for %s %s", x.host, x.listen)
		}
	}
	copyState := *state
	copyState.ServerName = "edge.owned.test"
	if current.allows("owned.test", d.Listen, &copyState, now) {
		t.Fatal("ordinary SNI reached protected upstream")
	}
	d.Devices[0].Revoked = true
	revoked, err := compileFrontendDeviceGate(d)
	if err != nil || revoked.allows("owned.test", d.Listen, state, now) {
		t.Fatal("revoked device still authorized")
	}
}
