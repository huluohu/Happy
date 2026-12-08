package core

import "testing"

func TestFrontendDeviceSiteConvertsLegacyProtectionWithoutClearingIt(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	rev := uint64(0)
	apply := func(cmd FrontendDeviceCommand) FrontendDeviceGateView {
		t.Helper()
		cmd.Revision, cmd.Confirm = &rev, true
		out, err := g.SetFrontendDeviceGate(p, cmd)
		if err != nil {
			t.Fatal(cmd.Action, err)
		}
		rev = out.State.Revision
		return out.State
	}
	first := apply(FrontendDeviceCommand{Action: "issue", Label: "Original tablet", Password: "Synthetic tablet export"}).Devices[0].ID
	second := apply(FrontendDeviceCommand{Action: "issue", Label: "Original phone", Password: "Synthetic phone export"}).Devices[1].ID
	legacy := apply(FrontendDeviceCommand{Action: "protect", Host: "business.test", Listen: s.Listen})
	if legacy.Host != "business.test" {
		t.Fatal("legacy fixture wasn't protected")
	}
	before, ok := g.frontendDeviceRuntime.Load().site("business.test")
	if !ok || len(before.allowed) != 2 {
		t.Fatal("legacy rule must have both enrolled identities")
	}
	after := apply(FrontendDeviceCommand{Action: "save-site", Host: "business.test", Listen: s.Listen, DeviceIDs: []string{first}})
	scope, ok := g.frontendDeviceRuntime.Load().site("business.test")
	if !ok || after.Host != "" || len(after.Sites) != 1 || len(scope.allowed) != 1 || scope.allowed[first].IsZero() || !scope.allowed[second].IsZero() {
		t.Fatal("conversion did not narrow the same protected host in one revision")
	}
}
