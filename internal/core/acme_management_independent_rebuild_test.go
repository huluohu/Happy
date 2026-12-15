package core

import (
	"context"
	"testing"
	"time"
)

func TestIndependentManagementRebuildBoundAuthorityAndSource(t *testing.T) {
	for _, kind := range []string{"unissued", "forged-pointer", "session-expiry", "retired", "host-port", "full-spec", "vault-close", "installation-copy-close", "ordinary-execute"} {
		t.Run(kind, func(t *testing.T) {
			g, p, v, i, d := acmeManagementFixture(t)
			if e := g.InstallACME(p, i); e != nil {
				t.Fatal(e)
			}
			r, e := g.PreviewACME(context.Background(), p, d)
			if e != nil || r.Executable {
				t.Fatal("baseline", e)
			}
			switch kind {
			case "unissued":
				p.authority.issued = false
			case "forged-pointer":
				a := *p.authority
				p.authority = &a
			case "session-expiry":
				g.now = func() time.Time { return p.authority.expires }
			case "retired":
				p.authority.retired = true
			case "host-port":
				g.state.Services[len(g.state.Services)-1].HTTPHost = "example.test:18081"
			case "full-spec":
				g.state.Services[len(g.state.Services)-1].HTTPPreserveHost = true
			case "vault-close":
				v.Close()
			case "installation-copy-close":
				copy := *i
				copy.Close()
			case "ordinary-execute":
				if _, e := g.Execute(p, r.ID, "independent-acme-execute"); e == nil {
					t.Fatal("nonexecutable preview executed")
				}
				return
			}
			if _, e := g.PreviewACME(context.Background(), p, d); e == nil {
				t.Fatal("invalid binding still previews")
			}
			g.mu.Lock()
			e = g.acmeApprovalLiveLocked(p, r.ID)
			g.mu.Unlock()
			if e == nil {
				t.Fatal("old approval remains live")
			}
		})
	}
}

func TestIndependentManagementAvailabilityIsPreviewOnly(t *testing.T) {
	g, p, _, i, d := acmeManagementFixture(t)
	before, e := g.ACMEStatus(p)
	if e != nil || before.Available || before.ExecutionAvailable || before.Runtime != "off" {
		t.Fatal("uninstalled available", before, e)
	}
	if e = g.InstallACME(p, i); e != nil {
		t.Fatal(e)
	}
	after, e := g.ACMEStatus(p)
	if e != nil || !after.Available || after.ExecutionAvailable || after.Runtime != "preview_only" || after.BlockedReason != "durable_issuer_uninstalled" {
		t.Fatal("preview availability escalated", after, e)
	}
	r, e := g.PreviewACME(context.Background(), p, d)
	if e != nil || r.Executable {
		t.Fatal("preview executable", e)
	}
	i.Close()
	closed, e := g.ACMEStatus(p)
	if e != nil || closed.Available || closed.ExecutionAvailable || closed.Runtime != "off" {
		t.Fatal("closed remains available", closed, e)
	}
}
