//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/identity"
)

const (
	restoreFixtureUser       = "restore-owner"
	restoreFixturePassword   = "synthetic fixture only: managed restore owner"
	restoreManagementNetwork = "172.30.92.0/24"
)

func TestManagedComposeRestoreWithoutIssuer(t *testing.T) {
	if os.Getenv("HAPPY_MANAGED_RESTORE_NO_NETWORK") != "1" {
		t.Skip("requires a fresh isolated Linux network namespace with no routes or external interface")
	}
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil || strings.Count(strings.TrimSpace(string(routes)), "\n") != 0 {
		t.Fatal("expected empty IP routing table")
	}
	devices, err := os.ReadFile("/proc/net/dev")
	lines := strings.Split(strings.TrimSpace(string(devices)), "\n")
	if err != nil || len(lines) != 3 || !strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:") {
		t.Fatal("expected only loopback in private network namespace")
	}
	if stage := os.Getenv("HAPPY_MANAGED_RESTORE_STAGE"); stage != "" {
		runManagedComposeRestoreStage(t, os.Getenv("HAPPY_MANAGED_RESTORE_DATA"), os.Getenv("HAPPY_MANAGED_RESTORE_LISTEN"), stage)
		return
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := listener.Addr().String()
	listener.Close()
	// Keep only synthetic TCP peers alive across the independent app processes.
	var targets [2]string
	for i := range targets {
		upstream, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer upstream.Close()
		targets[i] = upstream.Addr().String()
		probe, err := net.DialTimeout("tcp4", targets[i], 500*time.Millisecond)
		if err != nil {
			t.Fatalf("isolated loopback peer is unavailable: %v", err)
		}
		probe.Close()
		go func() {
			for {
				c, err := upstream.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	parent := t.TempDir()
	data, restored := filepath.Join(parent, "application"), filepath.Join(parent, "restored-application")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(dir, stage string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedComposeRestoreWithoutIssuer$", "-test.v")
		child.Env = append(os.Environ(), "HAPPY_MANAGED_RESTORE_STAGE="+stage, "HAPPY_MANAGED_RESTORE_DATA="+dir, "HAPPY_MANAGED_RESTORE_LISTEN="+listen,
			"HAPPY_MANAGED_RESTORE_FIXTURE_TARGET1="+targets[0], "HAPPY_MANAGED_RESTORE_FIXTURE_TARGET2="+targets[1])
		got, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("stage %s: %v\n%s", stage, err, got)
		}
		t.Logf("%s: %s", stage, got)
	}
	run(data, "install-and-enable")
	run(data, "restart-original")
	copyManagedRestoreFixture(t, data, restored)
	run(restored, "restart-restored-paused")
	run(restored, "approve-restored")
	run(restored, "restart-approved-restored")
	run(data, "restart-original")
}

func copyManagedRestoreFixture(t *testing.T, data, restored string) {
	t.Helper()
	err := filepath.WalkDir(data, func(source string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(data, source)
		if err != nil {
			return err
		}
		dest := filepath.Join(restored, name)
		if entry.IsDir() {
			return os.Mkdir(dest, 0700)
		}
		if !entry.Type().IsRegular() {
			t.Fatal("unexpected nonregular fixture file", name)
		}
		raw, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		defer clear(raw)
		return os.WriteFile(dest, raw, 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func runManagedComposeRestoreStage(t *testing.T, data, listen, stage string) {
	t.Helper()
	path := filepath.Join(data, "state.json")
	if stage == "install-and-enable" {
		policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"local test","license":"CC0","entries":["synthetic prohibited value"]}`))
		if err != nil {
			t.Fatal(err)
		}
		id, err := OpenLocalIdentity(path, policy)
		if err != nil {
			t.Fatal(err)
		}
		draft, err := id.Preview(LocalIdentityDraft{Operation: "initialize", Username: restoreFixtureUser, DisplayName: "Fixture owner"}, restoreFixturePassword)
		if err == nil {
			_, err = id.Execute(draft.ID, true)
		}
		id.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	g, err := OpenWithOptions(path, OpenOptions{ManagementNetwork: restoreManagementNetwork, ManagementPort: 18443, ManagementHost: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	p, err := g.AuthenticateIdentity(restoreFixtureUser, restoreFixturePassword, NewID())
	if err != nil {
		t.Fatal(err)
	}
	if stage == "install-and-enable" {
		seedManagedRestoreRouteAndMaterial(t, g, p, listen)
	}
	g.ConfigureComposePairRenewal(t.Context(), data, netip.MustParsePrefix(restoreManagementNetwork))
	if stage == "install-and-enable" {
		installManagedRestoreProfile(t, g, p, listen)
	}
	setup, err := g.ReadComposePairRenewal(p)
	if err != nil || setup.Phase != "configured" {
		t.Fatalf("managed profile was not loaded: %s %v", setup.Phase, err)
	}
	read := func() *FrontendPairRenewalStatus {
		t.Helper()
		status, e := g.ReadFrontendTLS(p)
		if e != nil || status.PairRenewal == nil {
			t.Fatalf("managed TLS pair absent: %v", e)
		}
		return status.PairRenewal
	}
	status := read()
	fingerprint, e := os.ReadFile(filepath.Join(data, "fixture-leaf.sha256"))
	if e != nil {
		t.Fatal(e)
	}
	if len(status.Hosts) != 2 || status.Hosts[0] != "owned.test" || status.Hosts[1] != "edge.owned.test" || status.ActiveLeafSHA256 != string(fingerprint) {
		t.Fatal("both TLS names and previous leaf should remain enrolled")
	}
	if stage == "install-and-enable" || stage == "approve-restored" || stage == "restart-restored-paused" {
		if status.Enabled || status.Phase != "paused" || g.nativeSharedTLS.control.done != nil {
			t.Fatalf("expected paused with no worker before explicit review: enabled=%t phase=%s", status.Enabled, status.Phase)
		}
	}
	if stage == "install-and-enable" || stage == "approve-restored" {
		receipt, e := g.SetFrontendPairRenewal(p, FrontendPairRenewalCommand{Action: "enable", Confirm: true, Binding: status.Binding, Revision: &status.Revision})
		if e != nil || receipt == nil || !receipt.Enabled || receipt.Revision != status.Revision+1 {
			t.Fatalf("explicit approval did not persist: %v", e)
		}
		status = read()
	}
	if stage != "restart-restored-paused" && (!status.Enabled || status.Phase != "scheduled" || g.nativeSharedTLS.control.done == nil) {
		t.Fatalf("reviewed directory was not scheduled: enabled=%t phase=%s", status.Enabled, status.Phase)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var disk struct {
		FrontendPairRenewal *frontendPairRenewalDisk `json:"frontendPairRenewal"`
	}
	if json.Unmarshal(raw, &disk) != nil || disk.FrontendPairRenewal == nil || !disk.FrontendPairRenewal.Enabled {
		t.Fatal("expected persisted enabled approval")
	}
	pin, e := readComposeActivationPin(data)
	if e != nil || disk.FrontendPairRenewal.ComposeActivation == nil ||
		(pin == *disk.FrontendPairRenewal.ComposeActivation) != (stage != "restart-restored-paused") {
		t.Fatal("approval did not remain tied to exact app-data directory")
	}
	journal, err := filepath.Glob(filepath.Join(data, "paired-frontend-renewal", "*", "dns01-*"))
	if err != nil || len(journal) != 0 {
		t.Fatal("test must not produce issuer order state")
	}
}

func restoreFixturePEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func seedManagedRestoreRouteAndMaterial(t *testing.T, g *Gateway, p Principal, listen string) {
	t.Helper()
	key := freshWireKey(t)
	rootKey, root, _ := freshWireRoots(t)
	now := time.Now().UTC()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "owned.test"},
		DNSNames: []string{"*.owned.test", "owned.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if window := observedCertificateRenewalWindow(parsed, now); window == nil || window.StartsAt.Before(now.Add(time.Hour)) {
		t.Fatal("fixture leaf must not be within an issuance window")
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), rootPEM...)
	cert, err := g.PreviewPublicCertificate(p, "managed-fixture-cert", string(chain), true)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := g.Execute(p, cert.ID, NewID()); err != nil || result.Status != "succeeded" {
		t.Fatalf("add certificate: %v %s", err, result.Status)
	}
	_, port, _ := net.SplitHostPort(listen)
	hosts := []string{"owned.test", "edge.owned.test"}
	targets := []string{os.Getenv("HAPPY_MANAGED_RESTORE_FIXTURE_TARGET1"), os.Getenv("HAPPY_MANAGED_RESTORE_FIXTURE_TARGET2")}
	for _, target := range targets {
		a, err := netip.ParseAddrPort(target)
		if err != nil || a.Addr().String() != "127.0.0.1" || a.Port() == 0 {
			t.Fatal("fixture target must be an owned IPv4 loopback peer")
		}
	}
	for i, host := range hosts {
		s := Spec{Kind: "http", Name: []string{"managed-apex", "managed-edge"}[i], Enabled: true, Listen: listen,
			HTTPHost: net.JoinHostPort(host, port), Target: targets[i]}
		draft, e := g.Preview(p, s)
		if e != nil {
			t.Fatal(e)
		}
		if result, e := g.Execute(p, draft.ID, NewID()); e != nil || result.Status != "succeeded" {
			t.Fatalf("add route: %v %s", e, result.Status)
		}
	}
	status, err := g.Snapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := restoreFixturePEM(t, key)
	defer clear(leafPEM)
	material, err := g.StageFrontendTLSMaterial(p, "managed-fixture-cert", status.Version, leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	tlsReview, err := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: listen, Version: status.Version, Enabled: true,
		Certificates: []FrontendTLSCertificateDraft{{Certificate: "managed-fixture-cert", MaterialID: material.ID, Hosts: hosts}}})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := g.ExecuteFrontendTLS(p, tlsReview.ID, NewID()); err != nil || result.Status != "succeeded" {
		t.Fatalf("approve HTTPS: %v %s", err, result.Status)
	}
	_, transportRoot, _ := freshWireRoots(t)
	profile, err := json.Marshal(ownedDNS01Profile{Version: 2, Name: "owned.test", Alias: "_acme-challenge.owned.validation.test",
		Zone: "validation.test", DNSAddress: "172.30.95.12:15353", TSIGName: "fixture.validation.test",
		TSIGSecret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'a'}, 32)), Directory: "https://ca.owned.test:18444/acme/directory",
		CAAddress: "172.30.95.11:18444", TransportRootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: transportRoot.Raw})),
		IssuerRootPEM: string(rootPEM), AccountKeyPEM: string(restoreFixturePEM(t, freshWireKey(t))), LeafKeyPEM: string(leafPEM)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(profile)
	if err := os.WriteFile(filepath.Join(filepath.Dir(g.path), "fixture-leaf.sha256"), []byte(certificateHash(der)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(g.path), "fixture-profile.json"), profile, 0600); err != nil {
		t.Fatal(err)
	}
}

func installManagedRestoreProfile(t *testing.T, g *Gateway, p Principal, listen string) {
	t.Helper()
	path := filepath.Join(filepath.Dir(g.path), "fixture-profile.json")
	profile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(profile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	view, err := g.ManageComposePairRenewal(p, ComposePairRenewalRequest{Action: "preview", Listen: listen, Apex: "owned.test", Child: "edge.owned.test",
		IssuerSubnet: "172.30.95.0/24", Profile: string(profile), Account: "https://ca.owned.test:18444/acme/acct/1", RenewalDays: 1})
	if err != nil || view.Review == nil {
		t.Fatalf("managed renewal preview: %v", err)
	}
	if _, err := g.ManageComposePairRenewal(p, ComposePairRenewalRequest{Action: "install", Token: view.Review.Token, Confirm: true}); err != nil {
		t.Fatal(err)
	}
}
