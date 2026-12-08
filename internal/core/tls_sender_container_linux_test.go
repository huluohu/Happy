//go:build linux

package core

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/identity"
)

func TestContainerCertificateSenderConfinesExactBridgePeer(t *testing.T) {
	n := netip.MustParsePrefix("172.30.92.0/24")
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("172.30.92.4")}
	for _, tt := range []struct {
		socket string
		want   bool
	}{
		{"172.30.92.5:16210", true},
		{"172.30.92.0:16210", false},
		{"172.30.92.1:16210", false},
		{"172.30.92.4:16210", false},
		{"172.30.92.255:16210", false},
		{"172.30.93.5:16210", false},
		{"127.0.0.1:16210", false},
		{"169.254.169.254:16210", false},
		{"[::ffff:172.30.92.5]:16210", false},
		{"peer.invalid:16210", false},
		{"172.30.92.5:80", false},
		{"172.30.92.5:016210", false},
	} {
		if got := composeHandoffPeerAllowed(n, tt.socket, local); got != tt.want {
			t.Errorf("%s eligible = %t; want %t", tt.socket, got, tt.want)
		}
	}
	if composeHandoffPeerAllowed(n, "172.30.92.5:16210", local[:1]) {
		t.Fatal("another private subnet is not this container's management bridge")
	}
}

func TestManagedCertificateSenderAvailableForExtendedLocalRenewal(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	n := &nativeSharedTLS{paired: &OwnedDNS01Renewal{maxGenerations: 12}, control: &frontendRenewalControl{}}
	g := &Gateway{state: textDiskFixture(identity.Book{}, 5), nativeSharedTLS: n}
	g.ConfigureManagedTLSSender(dir)
	if g.managedTLSSender == nil {
		t.Fatal("an extended local renewal plan cannot enroll an independently authorized receiver")
	}
	defer g.closeManagedTLSSenderLocked()
}

func TestManagedCertificateSenderPinsFreshAndHistoricalAnchorsSeparately(t *testing.T) {
	initial, first, second, foreign := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("a", 64)
	a := &OwnedDNS01Renewal{intent: acmeissuer.Intent{Names: []string{"*.owned.test", "owned.test"}, PreviousFingerprint: second}}
	one, two := make([]acmeissuer.Record, a.recordCount()), make([]acmeissuer.Record, a.recordCount())
	one[len(one)-1].Fingerprint, two[len(two)-1].Fingerprint = first, second
	a.past = []*ownedDNS01Journal{{records: one}, {records: two}}
	for _, row := range []struct {
		leaf         string
		fresh, saved bool
	}{
		{initial, false, true}, {first, false, true}, {second, true, true}, {foreign, false, false}, {"", false, false},
	} {
		if a.managedHandoffAnchor(initial, row.leaf, true) != row.fresh || a.managedHandoffAnchor(initial, row.leaf, false) != row.saved {
			t.Fatalf("unexpected managed eligibility for %q", row.leaf)
		}
	}
}

func TestManagedCertificateSenderDoesNotCarryRemotePermissionWithLocalDeadline(t *testing.T) {
	local, oldPeer, newPeer := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	row := &frontendPairRenewalDisk{Binding: oldPeer, GrantScope: local, GrantExtension: "2027-01-01T00:00:00Z", Enabled: true}
	if row.Binding == newPeer || row.localGrantExtension(local) == "" || row.localGrantExtension(newPeer) != "" {
		t.Fatal("the local scope was discarded or the remote approval was inherited")
	}
	row.GrantScope, row.Binding = "", local
	if row.localGrantExtension(local) == "" || row.localGrantExtension(newPeer) != "" {
		t.Fatal("legacy local-only extension did not retain its original enrollment scope")
	}
}
