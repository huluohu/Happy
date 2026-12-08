package core

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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

func TestFrontendDeviceGateReissuesOnlyChosenCertificate(t *testing.T) {
	g := openTest(t)
	if err := g.installIdentity(fixtureIdentity(t)); err != nil {
		t.Fatal(err)
	}
	p := dockerFreshOwner(t, g)
	revision := uint64(0)
	send := func(action, label, id string, confirm bool) (FrontendDeviceReply, error) {
		return g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: action, Label: label, ID: id, Revision: &revision, Confirm: confirm, Password: "Synthetic reissue export pass"})
	}
	first, err := send("issue", "First", "", true)
	if err != nil {
		t.Fatal(err)
	}
	revision = first.State.Revision
	second, err := send("issue", "Sibling", "", true)
	if err != nil {
		t.Fatal(err)
	}
	oldID, siblingID := second.State.Devices[0].ID, second.State.Devices[1].ID
	if _, err := send("reissue", "", oldID, true); err == nil {
		t.Fatal("stale review rotated device")
	} else {
		code(t, err, "config_conflict")
	}
	revision = second.State.Revision
	if _, err := send("reissue", "", oldID, false); err == nil {
		t.Fatal("unconfirmed review rotated device")
	} else {
		code(t, err, "config_conflict")
	}
	out, err := send("reissue", "", oldID, true)
	if err != nil {
		t.Fatal(err)
	}
	pfx, err := base64.StdEncoding.DecodeString(out.PFX)
	if err != nil {
		t.Fatal(err)
	}
	_, certificate, _, err := pkcs12.DecodeChain(pfx, "Synthetic reissue export pass")
	if err != nil {
		t.Fatal(err)
	}
	devices := out.State.Devices
	if len(devices) != 2 || devices[0].Label != "First" || devices[0].Revoked || devices[0].ID == oldID || devices[0].ID != certificateHash(certificate.Raw) || devices[1].ID != siblingID || out.State.Revision != revision+1 {
		t.Fatal("replacement did not change exactly the chosen credential")
	}
	active := g.frontendDeviceRuntime.Load()
	if !active.allowed[oldID].IsZero() || active.allowed[devices[0].ID].IsZero() || active.allowed[siblingID].IsZero() {
		t.Fatal("live trust was not replaced atomically")
	}
	revision = out.State.Revision
	if _, err := send("reissue", "", oldID, true); err == nil {
		t.Fatal("retired identity unexpectedly reissued")
	}
}

func TestFrontendDeviceGateReissueDoesNotExportWhenSaveIsUnknown(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	revision := uint64(0)
	first, err := g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: "issue", Label: "Original", Revision: &revision, Confirm: true, Password: "Synthetic original export"})
	if err != nil {
		t.Fatal(err)
	}
	revision = first.State.Revision
	protected, err := g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: "protect", Host: "business.test", Listen: s.Listen, Revision: &revision, Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	revision = protected.State.Revision
	g.writer = &failingWriter{path: g.path, at: 1, after: true}
	cmd := FrontendDeviceCommand{Action: "reissue", ID: first.State.Devices[0].ID, Revision: &revision, Confirm: true, Password: "Synthetic replacement export"}
	reply, err := g.SetFrontendDeviceGate(p, cmd)
	code(t, err, "outcome_unknown")
	if reply.PFX != "" {
		t.Fatal("unconfirmed write exported a private key")
	}
	active := g.frontendDeviceRuntime.Load()
	if !active.protects("business.test") || len(active.allowed) != 0 || !active.allows("other.test", s.Listen, nil, g.now()) {
		t.Fatal("uncertain save did not fail closed only on the protected site")
	}
	_, err = g.SetFrontendDeviceGate(p, cmd)
	code(t, err, "recovery_required")
}
