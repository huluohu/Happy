package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Reconstructed fixture; not a recovered copy of the lost management tests.
func acmeManagementFixture(t *testing.T) (*Gateway, Principal, *ACMEVault, *ACMEInstallation, ACMEDraft) {
	t.Helper()
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	path, master, b := acmeVaultFixture(t)
	b.Owner = p.Actor
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Close)
	a, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	l, e := v.Stage(b, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	cert, _, _ := dockerTLSFixture(t)
	c := acmeInstallationInput{Version: 1, ID: "test-install", IssuerID: "test-issuer", AccountID: "test-account", SourceService: "challenge-source", IdentityEpoch: p.IdentityEpoch, Binding: b, Account: a, Leaves: []ACMEVaultRef{l}, DirectoryURL: "https://issuer.test:18443/directory", Address: "127.0.0.1:18443", TermsURL: "https://issuer.test:18443/terms", TransportCertificates: [][]byte{cert.Certificate[1]}, IssuerCertificates: [][]byte{cert.Certificate[1]}}
	raw, _ := json.Marshal(c)
	native := filepath.Join(localPrivateDir(t), "native.json")
	if e = os.WriteFile(native, raw, 0600); e != nil {
		t.Fatal(e)
	}
	i, e := OpenACMEInstallation(native, v)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(i.Close)
	g.mu.Lock()
	g.state.Services = append(g.state.Services, Spec{Kind: "http", Name: c.SourceService, Listen: "127.0.0.1:18080", HTTPHost: "example.test:18080", Enabled: true})
	g.mu.Unlock()
	return g, p, v, i, ACMEDraft{Operation: "acme.issue", Installation: c.ID, Account: c.AccountID, SourceService: c.SourceService, LeafID: l.ID, CertificateName: "issued-public", Names: []string{"example.test"}, AcceptTerms: true}
}
func TestACMEManagementRebuildPureBoundPreview(t *testing.T) {
	g, p, v, i, d := acmeManagementFixture(t)
	before, _ := os.ReadFile(filepath.Join(v.path, "vault.json"))
	if e := g.InstallACME(p, i); e != nil {
		t.Fatal(e)
	}
	r, e := g.PreviewACME(context.Background(), p, d)
	if e != nil || r.Executable || r.BlockedReason != "durable_issuer_uninstalled" || r.SourceHost != "example.test:18080" {
		t.Fatal(r, e)
	}
	d.Names[0] = "mutated.test"
	if g.acme.plans[r.ID].review.Names[0] != "example.test" {
		t.Fatal("caller aliases approval")
	}
	r.Names[0] = "mutated.test"
	if g.acme.plans[r.ID].review.Names[0] != "example.test" {
		t.Fatal("response aliases approval")
	}
	after, _ := os.ReadFile(filepath.Join(v.path, "vault.json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("preview wrote vault")
	}
	status, e := g.ACMEStatus(p)
	if e != nil || status.ExecutionAvailable {
		t.Fatal(status, e)
	}
}
func TestACMEManagementRebuildSourceSessionAndCancellation(t *testing.T) {
	for _, change := range []string{"source", "config", "identity", "close", "session", "cancel", "names", "terms", "leaf", "certificate"} {
		t.Run(change, func(t *testing.T) {
			g, p, _, i, d := acmeManagementFixture(t)
			if e := g.InstallACME(p, i); e != nil {
				t.Fatal(e)
			}
			ctx := context.Background()
			switch change {
			case "source":
				g.state.Services[len(g.state.Services)-1].HTTPHost = "other.test:18080"
			case "config":
				g.state.Version++
			case "identity":
				p.IdentityEpoch = "invalid"
			case "close":
				i.Close()
			case "session":
				p.Session = "copied-other-session"
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "names":
				d.Names = []string{"other.test"}
			case "terms":
				d.AcceptTerms = false
			case "leaf":
				d.LeafID = "other"
			case "certificate":
				g.state.Services = append(g.state.Services, Spec{Name: d.CertificateName, Kind: "certificate"})
			}
			if _, e := g.PreviewACME(ctx, p, d); e == nil {
				t.Fatal("unsafe preview accepted")
			}
		})
	}
}
func TestACMEManagementRebuildExpiry(t *testing.T) {
	g, p, _, i, d := acmeManagementFixture(t)
	if e := g.InstallACME(p, i); e != nil {
		t.Fatal(e)
	}
	r, e := g.PreviewACME(context.Background(), p, d)
	if e != nil {
		t.Fatal(e)
	}
	if !r.Expires.After(g.now()) || r.Expires.After(g.now().Add(5*time.Minute)) {
		t.Fatal("unbounded preview")
	}
	g.now = func() time.Time { return r.Expires }
	g.mu.Lock()
	e = g.acmeApprovalLiveLocked(p, r.ID)
	g.mu.Unlock()
	if e == nil {
		t.Fatal("expired approval accepted")
	}
}
