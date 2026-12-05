package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func transferPolicyFixture() *HTTPTransferPolicy {
	return &HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 120, UploadSeconds: 120, ResponseHeaderSeconds: 15}
}

func transferSpecFixture() Spec {
	return Spec{Name: "transfer", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", HTTPTransfer: transferPolicyFixture()}
}

// These vectors catch widened budgets, implicit defaults and permissive JSON aliases.
func TestHTTPTransferPolicyShapeAndBounds(t *testing.T) {
	for _, p := range []HTTPTransferPolicy{
		{Version: "bounded-v1", TotalSeconds: 120, UploadSeconds: 120, ResponseHeaderSeconds: 15},
		{Version: "bounded-v1", TotalSeconds: 5, UploadSeconds: 1, ResponseHeaderSeconds: 1},
		{Version: "bounded-v1", TotalSeconds: 900, UploadSeconds: 900, ResponseHeaderSeconds: 120},
	} {
		s := transferSpecFixture()
		s.HTTPTransfer = &p
		if e := validate(s); e != nil {
			t.Fatalf("valid policy rejected: %+v: %v", p, e)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*HTTPTransferPolicy)
	}{
		{"total-zero", func(p *HTTPTransferPolicy) { p.TotalSeconds = 0 }},
		{"total-four", func(p *HTTPTransferPolicy) { p.TotalSeconds = 4 }},
		{"total-over", func(p *HTTPTransferPolicy) { p.TotalSeconds = 901 }},
		{"total-negative", func(p *HTTPTransferPolicy) { p.TotalSeconds = -1 }},
		{"upload-zero", func(p *HTTPTransferPolicy) { p.UploadSeconds = 0 }},
		{"upload-over", func(p *HTTPTransferPolicy) { p.UploadSeconds = 901 }},
		{"upload-total-plus-one", func(p *HTTPTransferPolicy) { p.UploadSeconds = 121 }},
		{"upload-negative", func(p *HTTPTransferPolicy) { p.UploadSeconds = -1 }},
		{"header-zero", func(p *HTTPTransferPolicy) { p.ResponseHeaderSeconds = 0 }},
		{"header-over", func(p *HTTPTransferPolicy) { p.ResponseHeaderSeconds = 121 }},
		{"header-total-plus-one", func(p *HTTPTransferPolicy) { p.TotalSeconds = 5; p.UploadSeconds = 1; p.ResponseHeaderSeconds = 6 }},
		{"header-negative", func(p *HTTPTransferPolicy) { p.ResponseHeaderSeconds = -1 }},
		{"version", func(p *HTTPTransferPolicy) { p.Version = "bounded-v2" }},
		{"missing-version", func(p *HTTPTransferPolicy) { p.Version = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := transferSpecFixture()
			tc.edit(s.HTTPTransfer)
			code(t, validateHTTPTransfer(s), "http_transfer_policy_invalid")
			code(t, validate(s), "http_transfer_policy_invalid")
		})
	}
	for _, kind := range []string{"", "tcp", "udp", "static", "stun", "ddns", "certificate", "ipdb"} {
		s := transferSpecFixture()
		s.Kind = kind
		code(t, validateHTTPTransfer(s), "http_transfer_policy_invalid")
	}
	for _, action := range []string{"redirect", "unknown"} {
		s := transferSpecFixture()
		s.HTTPAction = action
		code(t, validateHTTPTransfer(s), "http_transfer_policy_invalid")
	}
	valid := `{"version":"bounded-v1","totalSeconds":120,"uploadSeconds":120,"responseHeaderSeconds":15}`
	for _, raw := range []string{
		`{}`, `null`, `[]`, `1`,
		`{"totalSeconds":120,"uploadSeconds":120,"responseHeaderSeconds":15}`,
		`{"version":"bounded-v1","uploadSeconds":120,"responseHeaderSeconds":15}`,
		`{"version":"bounded-v1","totalSeconds":120,"responseHeaderSeconds":15}`,
		`{"version":"bounded-v1","totalSeconds":120,"uploadSeconds":120}`,
		strings.Replace(valid, `"totalSeconds":120`, `"totalSeconds":120,"totalSeconds":120`, 1),
		strings.Replace(valid, `"version"`, `"Version"`, 1),
		strings.Replace(valid, `"totalSeconds"`, `"TotalSeconds"`, 1),
		strings.Replace(valid, `"uploadSeconds"`, `"UploadSeconds"`, 1),
		strings.Replace(valid, `"responseHeaderSeconds"`, `"ResponseHeaderSeconds"`, 1),
		strings.Replace(valid, `}`, `,"unknown":1}`, 1),
		strings.Replace(valid, `120`, `120.5`, 1),
		strings.Replace(valid, `120`, `1.2e2`, 1),
		strings.Replace(valid, `120`, `"120"`, 1),
		strings.Replace(valid, `120`, `null`, 1),
		strings.Replace(valid, `"bounded-v1"`, `"wrong"`, 1),
	} {
		t.Run(raw, func(t *testing.T) {
			// Reusing a populated target must not conceal a missing required field.
			p := *transferPolicyFixture()
			if e := json.Unmarshal([]byte(raw), &p); e == nil {
				t.Fatal("malformed policy decoded", raw)
			}
		})
	}
	for _, raw := range []string{`{"httpTransfer":null,"httpTransfer":null}`, `{"HTTPTransfer":null}`} {
		var s Spec
		if e := json.Unmarshal([]byte(raw), &s); e == nil {
			t.Fatal("ambiguous Spec field accepted", raw)
		}
	}
	for _, raw := range []string{`{}`, `{"httpTransfer":null}`} {
		s := transferSpecFixture()
		s.HTTPTransfer = nil
		if e := json.Unmarshal([]byte(raw), &s); e != nil || s.HTTPTransfer != nil || validate(s) != nil {
			t.Fatal("legacy nil behavior changed", e)
		}
	}
}

// These checks catch pointer sharing across every user-visible approval/state boundary.
func TestHTTPTransferCopiesAndDigest(t *testing.T) {
	s := transferSpecFixture()
	if copyHTTPTransfer(nil) != nil {
		t.Fatal("nil policy became explicit")
	}
	copied := copySpec(s)
	s.HTTPTransfer.TotalSeconds = 121
	if copied.HTTPTransfer.TotalSeconds != 120 {
		t.Fatal("copySpec aliases source")
	}
	for _, edit := range []func(*HTTPTransferPolicy){
		func(p *HTTPTransferPolicy) { p.Version = "bounded-v2" },
		func(p *HTTPTransferPolicy) { p.TotalSeconds = 121 },
		func(p *HTTPTransferPolicy) { p.UploadSeconds = 119 },
		func(p *HTTPTransferPolicy) { p.ResponseHeaderSeconds = 16 },
	} {
		changed := copySpec(copied)
		edit(changed.HTTPTransfer)
		if digest(changed) == digest(copied) || httpTransferEqual(changed.HTTPTransfer, copied.HTTPTransfer) || httpRequestPolicyEqual(changed, copied) {
			t.Fatal("approval or stop-first ignored policy parameter")
		}
	}
	legacy := copySpec(copied)
	legacy.HTTPTransfer = nil
	if digest(legacy) == digest(copied) || httpTransferEqual(nil, copied.HTTPTransfer) || !httpTransferEqual(nil, nil) || !httpTransferEqual(copied.HTTPTransfer, copyHTTPTransfer(copied.HTTPTransfer)) {
		t.Fatal("nil/explicit equality changed")
	}
	g, owner, _ := accessGateway(t)
	s = transferSpecFixture()
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	s.HTTPTransfer.TotalSeconds = 122
	plan.After.HTTPTransfer.UploadSeconds = 119
	if j, e := g.Execute(owner, plan.ID, "transfer-copies-create"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if p := g.state.Services[0].HTTPTransfer; p.TotalSeconds != 120 || p.UploadSeconds != 120 {
		t.Fatal("source/returned Plan changed approved state", p)
	}
	next := copySpec(g.state.Services[0])
	next.HTTPTransfer.TotalSeconds = 121
	plan, e = g.Preview(owner, next)
	if e != nil || plan.Before == nil {
		t.Fatal("missing before policy", e)
	}
	plan.Before.HTTPTransfer.TotalSeconds = 130
	plan.After.HTTPTransfer.TotalSeconds = 130
	if j, e := g.Execute(owner, plan.ID, "transfer-copies-update"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	state, e := g.Snapshot(owner)
	if e != nil {
		t.Fatal(e)
	}
	public, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	cloned := clone(g.state)
	summaries := SummarizeServices(state.Services)
	if len(summaries) != 1 || summaries[0].HTTPTransfer == nil || *summaries[0].HTTPTransfer != (HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 121, UploadSeconds: 120, ResponseHeaderSeconds: 15}) {
		t.Fatal("summary omitted public policy", summaries)
	}
	summaries[0].HTTPTransfer.TotalSeconds = 140
	if state.Services[0].HTTPTransfer.TotalSeconds != 121 {
		t.Fatal("summary aliases its source state")
	}
	state.Services[0].HTTPTransfer.TotalSeconds = 141
	if summaries[0].HTTPTransfer.TotalSeconds != 140 {
		t.Fatal("source state aliases summary")
	}
	public.Services[0].HTTPTransfer.TotalSeconds = 142
	cloned.Services[0].HTTPTransfer.TotalSeconds = 143
	state.Snapshots[1].Services[0].HTTPTransfer.ResponseHeaderSeconds = 16
	public.Snapshots[1].Services[0].HTTPTransfer.ResponseHeaderSeconds = 17
	cloned.Snapshots[1].Services[0].HTTPTransfer.ResponseHeaderSeconds = 18
	if g.state.Services[0].HTTPTransfer.TotalSeconds != 121 || g.state.Services[0].HTTPTransfer.ResponseHeaderSeconds != 15 || g.state.Snapshots[1].Services[0].HTTPTransfer.TotalSeconds != 120 || g.state.Snapshots[1].Services[0].HTTPTransfer.ResponseHeaderSeconds != 15 || next.HTTPTransfer.TotalSeconds != 121 {
		t.Fatal("state/history/public/summary copies contaminated each other")
	}
}

func TestHTTPTransferPolicyRequiresStop(t *testing.T) {
	for _, mode := range []string{"add", "change", "remove"} {
		t.Run(mode, func(t *testing.T) {
			g, owner, _ := accessGateway(t)
			s := transferSpecFixture()
			s.Listen = freeAddress(t)
			s.Target = echo(t)
			s.Enabled = true
			if mode == "add" {
				s.HTTPTransfer = nil
			}
			p, e := g.Preview(owner, s)
			if e != nil {
				t.Fatal(e)
			}
			if j, e := g.Execute(owner, p.ID, "transfer-enable"); e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			changed := copySpec(s)
			switch mode {
			case "add":
				changed.HTTPTransfer = transferPolicyFixture()
			case "change":
				changed.HTTPTransfer.UploadSeconds = 119
			case "remove":
				changed.HTTPTransfer = nil
			}
			// A listener move does not evade stop-first.
			changed.Listen = freeAddress(t)
			_, e = g.Preview(owner, changed)
			code(t, e, "http_request_policy_change_requires_restart")
			changed.Enabled = false
			if _, e := g.Preview(owner, changed); e != nil {
				t.Fatal("approved stop could not carry policy change", e)
			}
		})
	}
	g := openTest(t)
	viewer := owner
	viewer.Role = "viewer"
	if _, e := g.Preview(viewer, transferSpecFixture()); e == nil {
		t.Fatal("profile bypassed viewer permissions")
	}
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"other": true}
	if _, e := g.Preview(scoped, transferSpecFixture()); e == nil {
		t.Fatal("profile bypassed object scope")
	}
}
