//go:build linux && happy_managed_stcp_helper

package frpingress

import "testing"

func TestOrdinaryManagedHelperCompilesOpaqueApprovedRouteRoster(t *testing.T) {
	a := ordinaryAuthorityRoute{route: [32]byte{1}, service: ordinaryService{2}, principal: [32]byte{3}}
	b := ordinaryAuthorityRoute{route: [32]byte{4}, service: ordinaryService{5}, principal: [32]byte{6}}
	m := ordinaryHelperManifest{routes: []ordinaryAuthorityRoute{a, b}, frpNames: []string{"service-A", "service-B"}}
	roster, err := m.vendorRoster()
	if err != nil || len(roster) != 2 || roster[1].ID != b.route || roster[1].Leaf != b.principal {
		t.Fatalf("incorrect approval projection: %v", err)
	}
	pin, err := m.seal()
	if err != nil {
		t.Fatal(err)
	}
	m.frpNames[1] = "renamed-B"
	newPin, err := m.seal()
	if err != nil || newPin == pin {
		t.Fatal("unreviewed route label change did not change manifest")
	}
	m.routes[1].principal = a.principal
	if roster[1].Leaf != b.principal {
		t.Fatal("approved projection aliased source rows")
	}
	if _, err := m.vendorRoster(); err == nil {
		t.Fatal("same connector approved for sibling")
	}
}
