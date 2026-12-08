package core

import (
	"testing"
)

func TestFrontendDeviceSiteEditsAndReissuePreserveScope(t *testing.T) {
	g, p, a, _, _, draft := frontendSNISetupWithSecond(t, true)
	plan, e := g.PreviewFrontendTLS(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "device-site-approve"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	rev := uint64(0)
	apply := func(cmd FrontendDeviceCommand) FrontendDeviceGateView {
		t.Helper()
		cmd.Revision, cmd.Confirm = &rev, true
		out, e := g.SetFrontendDeviceGate(p, cmd)
		if e != nil {
			t.Fatal(cmd.Action, e)
		}
		rev = out.State.Revision
		return out.State
	}
	first := apply(FrontendDeviceCommand{Action: "issue", Label: "First", Password: "Synthetic first export"}).Devices[0].ID
	second := apply(FrontendDeviceCommand{Action: "issue", Label: "Second", Password: "Synthetic second export"}).Devices[1].ID
	save := func(host string, ids []string) FrontendDeviceGateView {
		return apply(FrontendDeviceCommand{Action: "save-site", Host: host, Listen: a.Listen, DeviceIDs: ids})
	}
	save("business.test", []string{first})
	save("second.test", []string{second})
	for _, ids := range [][]string{{first, first}, {"not-enrolled"}} {
		_, e = g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: "save-site", Host: "business.test", Listen: a.Listen, DeviceIDs: ids, Revision: &rev, Confirm: true})
		code(t, e, "invalid_input")
	}
	out := apply(FrontendDeviceCommand{Action: "reissue", ID: first, Password: "Synthetic replacement export"})
	current := out.Devices[0].ID
	if current == first || out.Sites[0].DeviceIDs[0] != current || out.Sites[1].DeviceIDs[0] != second {
		t.Fatal("reissue changed access outside the selected device")
	}
	out = save("business.test", []string{})
	if out.Sites[0].DeviceIDs == nil || len(out.Sites[0].DeviceIDs) != 0 || g.frontendDeviceRuntime.Load().allows("business.test", a.Listen, nil, g.now()) {
		t.Fatal("empty allowlist removed the protection")
	}
	apply(FrontendDeviceCommand{Action: "clear-site", Host: "business.test", Listen: a.Listen})
	v := g.frontendDeviceRuntime.Load()
	if !v.allows("business.test", a.Listen, nil, g.now()) || v.allows("second.test", a.Listen, nil, g.now()) {
		t.Fatal("clearing changed another policy")
	}
}

func TestFrontendDeviceSiteUnknownSaveFencesNewAndOldHosts(t *testing.T) {
	g, p, a, _, _, draft := frontendSNISetupWithSecond(t, true)
	plan, e := g.PreviewFrontendTLS(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "device-write-fence-approve"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	rev := uint64(0)
	credential, e := g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: "issue", Revision: &rev, Confirm: true, Label: "Only fixture device", Password: "Synthetic only export pass"})
	if e != nil {
		t.Fatal(e)
	}
	rev = credential.State.Revision
	old, e := g.SetFrontendDeviceGate(p, FrontendDeviceCommand{Action: "protect", Revision: &rev, Confirm: true, Host: "business.test", Listen: a.Listen})
	if e != nil {
		t.Fatal(e)
	}
	rev = old.State.Revision
	g.writer = &failingWriter{path: g.path, at: 1, after: true}
	cmd := FrontendDeviceCommand{Action: "save-site", Host: "second.test", Listen: a.Listen, DeviceIDs: []string{credential.State.Devices[0].ID}, Revision: &rev, Confirm: true}
	_, e = g.SetFrontendDeviceGate(p, cmd)
	code(t, e, "outcome_unknown")
	for _, host := range []string{"business.test", "second.test"} {
		scope, ok := g.frontendDeviceRuntime.Load().site(host)
		if !ok || scope.roots != nil || len(scope.allowed) > 0 {
			t.Fatalf("%s not fenced", host)
		}
	}
	if !g.frontendDeviceRuntime.Load().allows("ordinary.test", a.Listen, nil, g.now()) {
		t.Fatal("untouched site denied")
	}
}
