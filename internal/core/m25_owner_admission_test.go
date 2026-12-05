package core

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/identity"
)

func TestM25EnrolledFreshFolderAdmission(t *testing.T) {
	for _, name := range []string{"live exact owner", "viewer", "scoped owner", "revoked", "stale state", "wrong session", "existing root", "legacy review digest", "expired", "missing acknowledgement"} {
		t.Run(name, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			cfg := g.state.Version
			target := p
			if name == "viewer" || name == "scoped owner" {
				role := "viewer"
				scoped := name == "scoped owner"
				if scoped {
					role = "owner"
				}
				var names []string
				if scoped {
					names = []string{"owned-service"}
				}
				pw := "synthetic folder test user password"
				v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash(pw)
				if e != nil {
					t.Fatal(e)
				}
				if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "fixture-other", DisplayName: "Other", Role: role, Scoped: scoped, ServiceNames: names}, Verifier: v}); e != nil {
					t.Fatal(e)
				}
				target, e = g.AuthenticateIdentity("fixture-other", pw, "folder-admission-other")
				if e != nil {
					t.Fatal(e)
				}
			}
			disk := privateTestBytes(t, g.path)
			ack := initialFolderOwnerAcknowledgement{AcceptNewEmptyOnly: true, AcceptIncompatibleOlderReader: true, AcceptColdPairBackup: true}
			if name == "missing acknowledgement" {
				ack.AcceptColdPairBackup = false
			}
			proposal, review, e := g.previewFreshFolderAdmission(target, cfg, ack)
			if name == "viewer" || name == "scoped owner" || name == "missing acknowledgement" {
				if e == nil || proposal != nil || review != "" {
					t.Fatal("denied preview leaked plan")
				}
				if !bytes.Equal(disk, privateTestBytes(t, g.path)) {
					t.Fatal("denied preview wrote disk")
				}
				return
			}
			if e != nil || proposal == nil || len(review) != 64 {
				t.Fatal("owner preview missing", e)
			}
			second, e2, d2 := g.previewFreshFolderAdmission(target, cfg, ack)
			if e2 == review || d2 != nil || second == nil || second.plan.Binding == proposal.plan.Binding || second.plan.PlanID == proposal.plan.PlanID || second.plan.JobID == proposal.plan.JobID {
				t.Fatal("review reused server identity", d2)
			}

			switch name {
			case "revoked":
				g.RevokeAccountSession(target)
			case "wrong session":
				target, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "folder-admission-different")
				if e != nil {
					t.Fatal(e)
				}
			case "stale state":
				g.mu.Lock()
				g.state.Version++
				g.mu.Unlock()
			case "existing root":
				if e = os.Mkdir(fileInitRoot(g), 0700); e != nil {
					t.Fatal(e)
				}
			case "legacy review digest":
				legacy := fileInitPreview(t, g, p)
				review = legacy.Digest
			case "expired":
				when := proposal.plan.ExpiresAt
				g.now = func() time.Time { return when }
			}
			got, e := g.admitFreshFolderInMemory(target, proposal, review)
			if name == "live exact owner" {
				if e != nil || got.Plan.Purpose != initialFolderPurpose || got.Plan.Binding.OwnerID != p.Actor || got.Plan.Binding.Epoch != p.IdentityEpoch ||
					got.Job.Status != "running" || got.ReviewDigest != review || !strings.HasPrefix(got.Plan.Binding.Incarnation, "mi-") {
					t.Fatal("exact live proof admission failed", e)
				}
				if _, e = g.admitFreshFolderInMemory(target, proposal, review); e == nil {
					t.Fatal("review could be consumed again")
				}
			} else if e == nil || got != (initialFolderOwnerAdmission{}) {
				t.Fatal("invalid authority or review admitted")
			}
			if len(g.state.Jobs) != 0 || len(g.state.Keys) != 0 || !bytes.Equal(disk, privateTestBytes(t, g.path)) {
				t.Fatal("unpersisted admission wrote state or receipts")
			}
			if name != "existing root" {
				if _, e = os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
					t.Fatal("unpersisted admission touched companion")
				}
			}
		})
	}
}
