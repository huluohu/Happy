package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebDAVInitializationPublicProofAndOwnerOnlyAudit(t *testing.T) {
	g, p := fileInitializationGateway(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic other webdav identity")
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []identity.Account{{Username: "other-owner", DisplayName: "Other owner", Role: "owner"}, {Username: "dav-viewer", DisplayName: "Service viewer", Role: "viewer", Scoped: true, ServiceNames: []string{"private-dav"}}} {
		if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: account, Verifier: verifier}); e != nil {
			t.Fatal(e)
		}
	}
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("3", 32))
	if e != nil {
		t.Fatal(e)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, j := range state.Jobs {
		if j.ID == job.ID {
			found = true
			if j.Operation != webdavInitializeOperation || j.Status != "succeeded" {
				t.Fatal("initializer proof stripped", j)
			}
		}
	}
	if !found {
		t.Fatal("owner lost initializer")
	}
	own, e := g.QueryAudit(p, AuditQuery{Action: webdavInitializeOperation})
	if e != nil || len(own.Entries) != 1 || own.Entries[0].Action != webdavInitializeOperation {
		t.Fatal("initializer audit redacted", own, e)
	}
	for _, user := range []string{"other-owner", "dav-viewer"} {
		other, e := g.AuthenticateIdentity(user, "synthetic other webdav identity", "webdav-private-"+user)
		if e != nil {
			t.Fatal(e)
		}
		s, e := g.PublicState(other)
		if e != nil {
			t.Fatal(e)
		}
		for _, j := range s.Jobs {
			if j.ID == job.ID {
				t.Fatal("other actor saw private initializer", user)
			}
		}
		page, e := g.QueryAudit(other, AuditQuery{Action: webdavInitializeOperation})
		if e != nil || len(page.Entries) != 0 {
			t.Fatal("other actor saw private initialization audit", user, page, e)
		}
		export, e := g.ExportAllAuditAs(context.Background(), other, AuditFilter{Action: webdavInitializeOperation}, "en", AuditExportMarkdown)
		if e != nil || strings.Contains(export.Content, "webdav.initialize") {
			t.Fatal("private initializer leaked through export", user, e, export.Content)
		}
	}
}

func TestWebDAVPublicReceiptJSONDoesNotWeakenPrivateOwnerBinding(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	public, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("4", 32))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(public)
	if e != nil {
		t.Fatal("public receipt cannot be encoded", e)
	}
	var decoded Job
	if e = json.Unmarshal(raw, &decoded); e != nil || decoded.Actor != public.Actor {
		t.Fatal("public receipt cannot roundtrip", e)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = json.Marshal(state); e != nil {
		t.Fatal("public state cannot be encoded", e)
	}
	private := clone(g.state)
	for i := range private.Jobs {
		if private.Jobs[i].ID == public.ID {
			private.Jobs[i].Actor = public.Actor
		}
	}
	if validateWebDAVState(private) == nil {
		t.Fatal("pseudonymous receipt became a durable owner binding")
	}
	raw, e = json.Marshal(private)
	if e != nil {
		t.Fatal(e)
	}
	candidate := filepath.Join(filepath.Dir(g.path), "pseudonymous-candidate.json")
	if e = os.WriteFile(candidate, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = load(candidate); e == nil {
		t.Fatal("on-disk pseudonymous owner receipt was restored")
	}
}
