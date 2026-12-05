package core

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"strings"
	"testing"
	"time"
)

func deviceApprovedFixture(t *testing.T) (*Gateway, Principal, DeviceAuthorizationReview, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	g, p := devicePendingGateway(t)
	ready, key, id := deviceReadyPending(t, g)
	review, e := g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	if review.Role != p.Role || review.Scoped != p.Scoped || review.KeyDigest != ready.KeyDigest || review.Expires.Before(g.now()) {
		t.Fatal("inaccurate explicit rights review", review)
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "unapproved-browser-binding"); e == nil {
		t.Fatal("review authorized before Continue")
	}
	job, e := g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || job.Status != "succeeded" || job.Operation != "identity.device.approve" || job.Service != review.DeviceID {
		t.Fatal("approval", job, e)
	}
	repeated, e := g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || repeated.ID != job.ID {
		t.Fatal("duplicate authorization", repeated, e)
	}
	status, e := g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser)
	if e != nil || status.State != "approved" {
		t.Fatal("poll should report grant without issuing session", status, e)
	}
	return g, p, review, key, id
}
func deviceSignIn(t *testing.T, g *Gateway, key *ecdsa.PrivateKey, id []byte, count uint32) Principal {
	t.Helper()
	request, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "fresh-approved-device-browser")
	if e != nil {
		t.Fatal(e)
	}
	p, e := g.FinishPasskeyLogin(context.Background(), request.ID, "fresh-approved-device-browser", pkAssertion(t, key, id, request.Options.Response.Challenge.String(), "https://happy.example.test", count, 5), NewID())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestDeviceGrantApprovalFreshLoginRevocationAndBorrowedAuthority(t *testing.T) {
	g, owner, review, key, id := deviceApprovedFixture(t)
	device := deviceSignIn(t, g, key, id, 2)
	if device.Actor != owner.Actor || device.Session == owner.Session || g.CheckPrincipal(device) != nil {
		t.Fatal("not independently issued bounded formal session")
	}
	access, e := g.AcquireFileAccess(device)
	if e != nil {
		t.Fatal(e)
	}
	defer access.Close()
	list, e := g.ReadDeviceAuthorizations(owner)
	if e != nil || len(list.Devices) != 1 || !list.Devices[0].Active || list.Devices[0].ID != review.DeviceID {
		t.Fatal("device inventory", list, e)
	}
	revoke, e := g.PreviewDeviceRevocation(owner, review.DeviceID)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteDeviceChange(owner, revoke.ID, "k-"+strings.Repeat("b", 32))
	if e != nil || job.Status != "succeeded" || job.Operation != "identity.device.revoke" {
		t.Fatal(job, e)
	}
	if g.CheckPrincipal(device) == nil {
		t.Fatal("revoked source retained management authority")
	}
	select {
	case <-access.Context().Done():
	default:
		t.Fatal("borrowed authority not synchronously canceled")
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "revoked-source-browser"); e == nil {
		t.Fatal("revoked device can start ordinary login")
	}
	receipt, e := g.DeviceAuthorizationReceipt(owner, revoke.ID)
	if e != nil || receipt.ID != job.ID {
		t.Fatal("exact revoke receipt", receipt, e)
	}
	list, e = g.ReadDeviceAuthorizations(owner)
	if e != nil || len(list.Devices) != 1 || list.Devices[0].Active || !list.Devices[0].Revoked {
		t.Fatal("revocation provenance lost", list, e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 32 || disk.DeviceAuthorizations == nil {
		t.Fatal("schema32 private grant not durable", e)
	}
	public, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(public)
	if strings.Contains(string(raw), pkB64(id)) || strings.Contains(string(raw), "attestationObject") {
		t.Fatal("public state leaked credential")
	}
}
func TestDeviceGrantExpiryBoundsSessionAndCannotBeExtendedByPolling(t *testing.T) {
	g, p := devicePendingGateway(t)
	ready, key, id := deviceReadyPending(t, g)
	expires := g.now().UTC().Add(time.Minute)
	review, e := g.PreviewDeviceAuthorization(p, ready.Code, expires)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("c", 32)); e != nil {
		t.Fatal(e)
	}
	device := deviceSignIn(t, g, key, id, 2)
	if device.authority.expires.After(expires) {
		t.Fatal("session outlives explicitly approved device grant")
	}
	for i := 0; i < 3; i++ {
		g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser)
	}
	realNow := g.now
	g.mu.Lock()
	g.now = func() time.Time { return realNow().Add(2 * time.Minute) }
	g.mu.Unlock()
	if g.CheckPrincipal(device) == nil {
		t.Fatal("grant expiry checked only at login")
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "expired-device-browser"); e == nil {
		t.Fatal("poll renewed expiring grant")
	}
	list, e := g.ReadDeviceAuthorizations(p)
	if e != nil || len(list.Devices) != 1 || list.Devices[0].Active {
		t.Fatal("expired grant shown active", list, e)
	}
}

func TestDeviceGrantApprovedPrivateStateRoundTripPreservesCredentials(t *testing.T) {
	g, _, _, _, _ := deviceApprovedFixture(t)
	disk, e := load(g.path)
	if e != nil {
		t.Fatal("approved private schema32 failed exact envelope restore", e)
	}
	if disk.Passkeys == nil || len(disk.Passkeys.Records) != 1 || disk.Identity == nil || disk.DeviceAuthorizations == nil {
		t.Fatal("clone/restore discarded formal credentials")
	}
	cloned := clone(g.state)
	if cloned.Passkeys == nil || len(cloned.Passkeys.Records) != 1 || cloned.Identity == nil {
		t.Fatal("clone silently discarded source authority")
	}
}

func TestDeviceGrantOtherOwnerCannotReadPrivateAuditOrClaimPending(t *testing.T) {
	g, p := devicePendingGateway(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic other device owner identity")
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []identity.Account{{Username: "other-device-owner", DisplayName: "Other owner", Role: "owner"}, {Username: "scoped-device-owner", DisplayName: "Scoped owner", Role: "owner", Scoped: true, ServiceNames: []string{"private-device-service"}}} {
		if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: account, Verifier: verifier}); e != nil {
			t.Fatal(e)
		}
	}
	ready, _, _ := deviceReadyPending(t, g)
	other, e := g.AuthenticateIdentity("other-device-owner", "synthetic other device owner identity", "other-owner-browser")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	if _, e = g.PreviewDeviceAuthorization(other, ready.Code, g.now().UTC().Add(time.Hour)); e == nil {
		t.Fatal("other owner claimed same pending/code")
	}
	review, e := g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("d", 32))
	if e != nil {
		t.Fatal(e)
	}
	for _, username := range []string{"other-device-owner", "scoped-device-owner"} {
		foreign, e := g.AuthenticateIdentity(username, "synthetic other device owner identity", "foreign-device-browser-"+username)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(foreign); e != nil {
			t.Fatal(e)
		}
		if _, e = g.DeviceAuthorizationReceipt(foreign, review.ID); e == nil {
			t.Fatal("foreign owner got private receipt")
		}
		state, e := g.PublicState(foreign)
		if e != nil {
			t.Fatal(e)
		}
		for _, j := range state.Jobs {
			if j.ID == job.ID {
				t.Fatal("generic Jobs leaked other device", username)
			}
		}
		page, e := g.QueryAudit(foreign, AuditQuery{Action: deviceApproveOperation})
		if e != nil || len(page.Entries) != 0 {
			t.Fatal("generic audit leaked private device approval", username, page, e)
		}
		export, e := g.ExportAllAuditAs(context.Background(), foreign, AuditFilter{Action: deviceApproveOperation}, "en", AuditExportMarkdown)
		if e != nil || strings.Contains(export.Content, deviceApproveOperation) {
			t.Fatal("full audit export leaked other device", username, e)
		}
	}
}

func TestDeviceGrantPrivateMetadataCannotExpandWithoutMatchingApprovalDigest(t *testing.T) {
	g, _, _, _, _ := deviceApprovedFixture(t)
	state := clone(g.state)
	state.DeviceAuthorizations.Records[0].Expires = state.DeviceAuthorizations.Records[0].Expires.Add(time.Minute)
	raw, e := json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	var restored diskState
	if e = json.Unmarshal(raw, &restored); e == nil {
		t.Fatal("grant expiry expanded without original approval digest")
	}
}

func TestDeviceGrantReopenFlagAndM17SelfDeletionRemainAtomic(t *testing.T) {
	g, owner, review, key, id := deviceApprovedFixture(t)
	normal, nkey, nid := pkEnroll(t, g, owner)
	if _, e := g.ExecutePasskeyChange(owner, normal.ID, "ordinary-m17-enrollment"); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if e = reopened.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); e != nil {
		t.Fatal(e)
	}
	main, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-primary-browser")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(main); e != nil {
		t.Fatal(e)
	}
	devices, e := reopened.ReadPasskeys(main)
	if e != nil {
		t.Fatal(e)
	}
	var taggedID string
	for _, d := range devices.Devices {
		if d.Label == "Owned new device" {
			taggedID = d.ID
			if d.Active {
				t.Fatal("M18-off tagged key shown active through M17")
			}
		}
	}
	if taggedID == "" {
		t.Fatal("device credential provenance missing")
	}
	request, e := reopened.BeginPasskeyLogin(context.Background(), "fixture-owner", "default-off-device-browser")
	if e != nil {
		t.Fatal("ordinary independent key unavailable", e)
	}
	if _, e = reopened.FinishPasskeyLogin(context.Background(), request.ID, "default-off-device-browser", pkAssertion(t, key, id, request.Options.Response.Challenge.String(), "https://happy.example.test", 2, 5), NewID()); e == nil {
		t.Fatal("tagged credential bypassed M18 default-off through ordinary M17")
	}
	ordinary := deviceSignIn(t, reopened, nkey, nid, 1)
	if e = reopened.ConfigureDeviceAuthorization(); e != nil {
		t.Fatal(e)
	}
	tagged := deviceSignIn(t, reopened, key, id, 2)
	if e = reopened.CheckPrincipal(tagged); e != nil {
		t.Fatal(e)
	}
	deletion, e := reopened.PreviewPasskeyDeletion(main, taggedID, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.ExecutePasskeyChange(main, deletion.ID, "ordinary-delete-linked-device"); e != nil {
		t.Fatal("M17 self-delete broke schema32 binding", e)
	}
	if reopened.CheckPrincipal(tagged) == nil {
		t.Fatal("M17 deleted device source remains authoritative")
	}
	if e = reopened.CheckPrincipal(ordinary); e != nil {
		t.Fatal("unrelated ordinary M17 source was revoked", e)
	}
	status, e := reopened.ReadDeviceAuthorizations(main)
	if e != nil || len(status.Devices) != 1 || !status.Devices[0].Revoked || status.Devices[0].ID != review.DeviceID {
		t.Fatal("M17 deletion did not atomically revoke binding", status, e)
	}
	if _, e = load(path); e != nil {
		t.Fatal("M17 self-delete left orphaned schema32", e)
	}
	devices, e = reopened.ReadPasskeys(main)
	if e != nil || len(devices.Devices) != 1 {
		t.Fatal("ordinary key removed by device deletion", devices, e)
	}
	deletion, e = reopened.PreviewPasskeyDeletion(main, devices.Devices[0].ID, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.ExecutePasskeyChange(main, deletion.ID, "ordinary-final-key-delete"); e != nil {
		t.Fatal(e)
	}
	if reopened.CheckPrincipal(ordinary) == nil {
		t.Fatal("normal M17 delete lost revocation behavior")
	}
}

func TestDeviceGrantUnknownSaveReopenNeedsExplicitFlagAndFreshProof(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p := devicePendingGateway(t)
			ready, key, id := deviceReadyPending(t, g)
			review, e := g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour))
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			job, e := g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("e", 32))
			if e == nil || job.Status != "unknown" || !g.state.WriteBlocked {
				t.Fatal("save uncertainty not fenced", job, e)
			}
			path := g.path
			g.Close()
			r, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if e = r.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); e != nil {
				t.Fatal(e)
			}
			main, e := r.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unknown-recovery-primary")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = r.IssueManagementSession(main); e != nil {
				t.Fatal(e)
			}
			if _, e = r.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser); e == nil {
				t.Fatal("restart resurrected old pending/ticket")
			}
			if _, e = r.BeginPasskeyLogin(context.Background(), "fixture-owner", "without-explicit-device-enable"); e == nil {
				t.Fatal("M17 bypassed absent M18 flag")
			}
			view, e := r.ReadDeviceAuthorizations(main)
			if e != nil || view.Available {
				t.Fatal("disabled read-only state unavailable or falsely enabled", view, e)
			}
			if after {
				if len(view.Devices) != 1 || view.Devices[0].Active {
					t.Fatal("after-write provenance incorrect", view)
				}
			} else if len(view.Devices) != 0 {
				t.Fatal("before-write created device", view)
			}
			if e = r.ConfigureDeviceAuthorization(); e != nil {
				t.Fatal(e)
			}
			if _, e = r.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser); e == nil {
				t.Fatal("explicit flag revived stale request")
			}
			if after {
				fresh := deviceSignIn(t, r, key, id, 2)
				if r.CheckPrincipal(fresh) != nil {
					t.Fatal("durable approved key cannot freshly prove")
				}
			} else if _, e = r.BeginPasskeyLogin(context.Background(), "fixture-owner", "never-approved-browser"); e == nil {
				t.Fatal("before-write uncertainty became authorization")
			}
		})
	}
}

func TestDeviceGrantAccountChangeCancelsBorrowedAuthorityAndCannotEscalateChildExpiry(t *testing.T) {
	g, owner, review, key, id := deviceApprovedFixture(t)
	device := deviceSignIn(t, g, key, id, 2)
	access, e := g.AcquireFileAccess(device)
	if e != nil {
		t.Fatal(e)
	}
	defer access.Close()
	ready, _, _ := deviceReadyPending(t, g)
	if _, e = g.PreviewDeviceAuthorization(device, ready.Code, review.GrantExpires.Add(time.Second)); e == nil {
		t.Fatal("expiring device delegated beyond its own grant")
	}
	account, e := g.state.Identity.Resolve(owner.Actor, owner.AuthVersion)
	if e != nil {
		t.Fatal(e)
	}
	change := identity.Account{Username: account.Username, DisplayName: account.DisplayName, Role: account.Role, Scoped: account.Scoped, ServiceNames: append([]string{}, account.ServiceNames...)}
	if e = g.applyIdentity(owner.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: owner.Actor, Account: change}); e != nil {
		t.Fatal(e)
	}
	if g.CheckPrincipal(device) == nil {
		t.Fatal("account AuthVersion change left device session valid")
	}
	select {
	case <-access.Context().Done():
	default:
		t.Fatal("account change did not cancel borrowed authority")
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "changed-account-device-browser"); e == nil {
		t.Fatal("old grant silently reattached to new account AuthVersion")
	}
}
func TestDeviceGrantRealExpiryCancelsBorrowedContext(t *testing.T) {
	g, p := devicePendingGateway(t)
	ready, key, id := deviceReadyPending(t, g)
	expires := time.Now().UTC().Add(3 * time.Second)
	review, e := g.PreviewDeviceAuthorization(p, ready.Code, expires)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("f", 32)); e != nil {
		t.Fatal(e)
	}
	device := deviceSignIn(t, g, key, id, 2)
	access, e := g.AcquireFileAccess(device)
	if e != nil {
		t.Fatal(e)
	}
	defer access.Close()
	wait := time.NewTimer(time.Until(expires) + 2*time.Second)
	defer wait.Stop()
	select {
	case <-access.Context().Done():
	case <-wait.C:
		t.Fatal("real expiry did not terminate borrowed context")
	}
	if g.CheckPrincipal(device) == nil {
		t.Fatal("real expiry left API authority")
	}
}

func TestDeviceGrantGenericAccountExecutorCannotSubstituteDedicatedReceipt(t *testing.T) {
	g, p, review, _, _ := deviceApprovedFixture(t)
	if j, e := g.ExecuteAccountChange(p, review.ID, "k-"+strings.Repeat("a", 32)); e == nil {
		t.Fatal("typed device job accepted through generic account executor", j.Operation)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, j := range state.Jobs {
		if j.PlanID == review.ID {
			found = j.Operation == deviceApproveOperation && j.Service == review.DeviceID && j.Digest == review.Digest
		}
	}
	if !found {
		t.Fatal("public Job lost strict device operation/target proof")
	}
}

func TestDeviceGrantLinkedM17DeletionIsPrivateAcrossGenericAuditEntrypoints(t *testing.T) {
	g, p, _, _, _ := deviceApprovedFixture(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic unrelated owner for device audit")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "unrelated-device-auditor", DisplayName: "Other owner", Role: "owner"}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}
	passkeyID := g.state.DeviceAuthorizations.Records[0].PasskeyID
	deletion, e := g.PreviewPasskeyDeletion(p, passkeyID, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecutePasskeyChange(p, deletion.ID, "linked-passkey-delete-privacy")
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("unrelated-device-auditor", "synthetic unrelated owner for device audit", "other-auditor-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	state, e := g.PublicState(other)
	if e != nil {
		t.Fatal(e)
	}
	for _, j := range state.Jobs {
		if j.ID == job.ID {
			t.Error("generic Jobs disclosed device-linked M17 deletion")
		}
	}
	page, e := g.QueryAudit(other, AuditQuery{Action: passkeyDeleteOperation})
	if e != nil || len(page.Entries) != 0 {
		t.Error("generic audit disclosed device-linked M17 deletion", e)
	}
	exported, e := g.ExportAllAuditAs(context.Background(), other, AuditFilter{Action: passkeyDeleteOperation}, "en", AuditExportMarkdown)
	if e != nil || strings.Contains(exported.Content, passkeyDeleteOperation) {
		t.Error("full export disclosed device-linked M17 deletion", e)
	}
}

func TestDeviceGrantPageIsExactVersionBoundedAndOwn(t *testing.T) {
	g, p, review, _, _ := deviceApprovedFixture(t)
	page, e := g.ReadDeviceAuthorizationsPage(p, 0, 0)
	if e != nil || len(page.Devices) != 1 || page.Devices[0].ID != review.DeviceID || page.Total != 1 || page.NextOffset != 0 {
		t.Fatal(page, e)
	}
	if _, e = g.ReadDeviceAuthorizationsPage(p, -1, page.Version); e == nil {
		t.Fatal("negative offset")
	}
	if _, e = g.ReadDeviceAuthorizationsPage(p, 1, page.Version+1); e == nil {
		t.Fatal("stale paging version")
	}
	if _, e = g.ReadDeviceAuthorizationsPage(p, 0, page.Version+1); e == nil {
		t.Fatal("stale first page version")
	}
}
