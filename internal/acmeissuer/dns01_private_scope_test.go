package acmeissuer

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestPrivateDNS01RenewalRequiresExactDedicatedPeers(t *testing.T) {
	f := newWireDNSFixture(t, "owned.test")
	profile := f.profile
	profile.Pair = true
	const ca = "172.30.95.11:18443"
	const dns = "172.30.95.12:15353"
	profile.Address = dns
	const directory = "https://ca.owned.test:18443/acme/directory"
	network := netip.MustParsePrefix("172.30.95.0/24")
	management := netip.MustParsePrefix("172.30.92.0/24")
	cap, err := NewPrivatePairedDNS01(profile, directory, ca, network, management)
	if err != nil || cap.Binding() == "" {
		t.Fatalf("approved peer pair not admitted: %v", err)
	}
	if _, e := NewOwnedDNS01(profile); e == nil {
		t.Fatal("native constructor changed")
	}
	if !cap.admitsPrivateIssuer(directory, ca) || cap.admitsPrivateIssuer(directory, "172.30.95.13:18443") || cap.admitsPrivateIssuer("https://other.test:18443/acme/directory", ca) {
		t.Fatal("issuer pin did not bind directory and socket")
	}
	for _, tc := range []struct{ directory, ca, dns, network, management string }{
		{directory, ca, dns, "0.0.0.0/0", management.String()},
		{directory, ca, dns, "172.30.95.1/24", management.String()},
		{directory, ca, dns, network.String(), "172.30.95.128/25"},
		{directory, ca, dns, "172.30.0.0/16", management.String()},
		{directory, "169.254.169.254:18443", dns, network.String(), management.String()},
		{directory, ca, "172.30.92.2:15353", network.String(), management.String()},
		{directory, "172.30.95.1:18443", dns, network.String(), management.String()},
		{directory, ca, "172.30.95.255:15353", network.String(), management.String()},
		{directory, ca, "172.30.95.11:15353", network.String(), management.String()},
		{directory, ca, "172.30.95.12:53", network.String(), management.String()},
		{"https://outside.example:18443/acme/directory", ca, dns, network.String(), management.String()},
		{"https://ca.owned.test:18443/acme/directory?", ca, dns, network.String(), management.String()},
		{"https://ca.owned.test:18444/acme/directory", ca, dns, network.String(), management.String()},
	} {
		p := profile
		p.Address = tc.dns
		if _, e := NewPrivatePairedDNS01(p, tc.directory, tc.ca, netip.MustParsePrefix(tc.network), netip.MustParsePrefix(tc.management)); e == nil {
			t.Fatalf("unapproved peer configuration admitted: %+v", tc)
		}
	}
	if _, e := NewPrivatePairedDNS01(profile, directory, ca, network, netip.Prefix{}); e == nil {
		t.Fatal("missing management exclusion")
	}
	profile.Pair = false
	if _, e := NewPrivatePairedDNS01(profile, directory, ca, network, management); e == nil {
		t.Fatal("not restricted to the paired workflow")
	}
}

// The optional full wire witness needs the two fixture addresses assigned in
// an isolated Linux guest with no external interface.
func TestPrivateDNS01RenewalOnIsolatedGuest(t *testing.T) {
	if os.Getenv("HAPPY_DNS01_PRIVATE_GUEST_WITNESS") != "1" {
		t.Skip("isolated private-network guest not requested")
	}
	d := newWireDNSFixtureAt(t, "owned.test", "172.30.95.12:0")
	d.profile.Pair = true
	leafKey, accountKey, transportKey := key(t), key(t), key(t)
	rootKey, root, issuerRoots := roots(t)
	transportRootKey, transportRoot, transportRoots := roots(t)
	sign := func(template *x509.Certificate, pub *ecdsa.PublicKey, root *x509.Certificate, rootKey *ecdsa.PrivateKey) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, root, pub, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	leaf := func(serial int64, names []string, lifetime time.Duration) *x509.Certificate {
		now := time.Now().UTC()
		return &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: names,
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	}
	old := sign(leaf(2, []string{"*.owned.test", "owned.test"}, 22*time.Second), &leafKey.PublicKey, root, rootKey)
	transport := sign(leaf(3, []string{"issuer.owned.test"}, time.Hour), &transportKey.PublicKey, transportRoot, transportRootKey)
	l, err := tls.Listen("tcp4", "172.30.95.11:0", &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{transport}, PrivateKey: transportKey}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	f := &protocolFixture{t: t, dns01: d, dnsPair: true, distinctOrders: true, orders: 1,
		account: &accountKey.PublicKey, nonces: map[string]bool{}, root: root, rootKey: rootKey, issuerRoots: issuerRoots,
		server: &httptest.Server{URL: "https://issuer.owned.test:" + port}}
	server := &http.Server{Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: 2 * time.Second}
	defer server.Close()
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close(); <-done })

	network := netip.MustParsePrefix("172.30.95.0/24")
	management := netip.MustParsePrefix("172.30.92.0/24")
	cap, err := NewPrivatePairedDNS01(d.profile, f.url("directory"), l.Addr().String(), network, management)
	if err != nil {
		t.Fatal(err)
	}
	j, auth := &memoryJournal{}, &allowAuthority{}
	o := Options{DirectoryURL: f.url("directory"), Address: l.Addr().String(), TransportRoots: transportRoots, IssuerRoots: issuerRoots,
		AccountKey: accountKey, Authority: auth, Journal: j, Broker: NewBroker(), DNS01: cap, Timeout: 8 * time.Second, MaxRequests: 32}
	r := Request{ID: "private-successor", Binding: Binding{Owner: "owner", Session: "plan", Revision: 1},
		Names: cap.Names(), LeafKey: leafKey, PreviousFingerprint: recoveryHash(old)}
	account := f.url("account/1")
	if _, err := New(o); !errors.Is(err, ErrDenied) {
		t.Fatalf("normal issuance accepted private capability: %v", err)
	}
	intent, err := OwnedDNS01RenewalIntent(o, r, account, "")
	if err != nil {
		t.Fatal(err)
	}
	auth.inspect = func(i Intent) bool { return reflect.DeepEqual(i, intent) }
	wrong := o
	wrong.Address = net.JoinHostPort("172.30.95.13", port)
	if _, err := NewOwnedDNS01Renewal(wrong, r, [][]byte{old, root.Raw}, account, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("changed socket accepted: %v", err)
	}
	controller, err := NewOwnedDNS01Renewal(o, r, [][]byte{old, root.Raw}, account, "")
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	if _, err := controller.Issue(t.Context(), r); !errors.Is(err, ErrDenied) || j.saves != 0 {
		t.Fatalf("fresh issue from renewal controller: %v", err)
	}
	got, err := controller.RenewVerifiedWhenDue(t.Context(), r)
	next, ok := got.ReplacementFor(r.PreviousFingerprint)
	if err != nil || !ok || len(j.records) != 10 {
		t.Fatalf("paired renewal failed: %v", err)
	}
	if _, err := RestoreOwnedDNS01Renewal(t.Context(), j, auth, intent, issuerRoots); !errors.Is(err, ErrDenied) {
		t.Fatalf("unscoped restoration accepted: %v", err)
	}
	changedNetwork := netip.MustParsePrefix("172.30.95.0/25")
	other, err := NewPrivatePairedDNS01(d.profile, o.DirectoryURL, o.Address, changedNetwork, management)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.RestorePrivateRenewal(t.Context(), j, auth, intent, issuerRoots, false); !errors.Is(err, ErrDenied) {
		t.Fatalf("changed network scope restored receipt: %v", err)
	}
	recovered, err := cap.RestorePrivateRenewal(t.Context(), j, auth, intent, issuerRoots, false)
	replacement, ok := recovered.ReplacementFor(r.PreviousFingerprint)
	if err != nil || !ok || replacement.Fingerprint != next.Fingerprint {
		t.Fatalf("private receipt restore failed: %v", err)
	}
	add, del, rr := d.readback()
	f.mu.Lock()
	defer f.mu.Unlock()
	if add != 2 || del != 2 || !slices.Equal(rr, []string{"seed-unrelated"}) || f.orders != 2 || f.finalizePosts != 1 {
		t.Fatalf("unexpected DNS and CA effects: %d %d %v %d %d", add, del, rr, f.orders, f.finalizePosts)
	}
}
