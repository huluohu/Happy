package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"github.com/fxamacker/cbor/v2"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"os"
	"strings"
	"testing"
)

func pkB64(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func pkClient(challenge, origin, kind string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}
func pkRegistration(t *testing.T, c, origin string, flags byte) ([]byte, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id := make([]byte, 32)
	rand.Read(id)
	pk, e := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	if e != nil {
		t.Fatal(e)
	}
	rp := sha256.Sum256([]byte("happy.example.test"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags|0x40, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
	ad = append(ad, id...)
	ad = append(ad, pk...)
	obj, e := cbor.Marshal(map[string]any{"fmt": "none", "authData": ad, "attStmt": map[string]any{}})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": pkB64(id), "rawId": pkB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": pkB64(pkClient(c, origin, "webauthn.create")), "attestationObject": pkB64(obj), "transports": []string{"internal"}}, "clientExtensionResults": map[string]any{}})
	return raw, key, id
}
func pkAssertion(t *testing.T, key *ecdsa.PrivateKey, id []byte, c, origin string, count uint32, flags byte) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte("happy.example.test"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, count)
	cd := pkClient(c, origin, "webauthn.get")
	h := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, e := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": pkB64(id), "rawId": pkB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": pkB64(cd), "authenticatorData": pkB64(ad), "signature": pkB64(sig)}, "clientExtensionResults": map[string]any{}})
	return raw
}

func pkGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	if e := g.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func pkEnroll(t *testing.T, g *Gateway, p Principal) (PasskeyPlan, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	r, e := g.BeginPasskeyEnrollment(context.Background(), p, "synthetic persistent identity fixture", "My fixture key", "browser-bound-secret")
	if e != nil {
		t.Fatal(e)
	}
	raw, key, id := pkRegistration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	plan, e := g.PreviewPasskeyEnrollment(context.Background(), p, r.ID, "browser-bound-secret", raw)
	if e != nil {
		t.Fatal(e)
	}
	return plan, key, id
}
func TestPasskeyFormalAccountEnrollmentLoginAndDeletion(t *testing.T) {
	g, p := pkGateway(t)
	plan, key, id := pkEnroll(t, g, p)
	before, _ := g.ReadPasskeys(p)
	if len(before.Devices) != 0 {
		t.Fatal("preview enrolled")
	}
	job, e := g.ExecutePasskeyChange(p, plan.ID, "enroll-fixture")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	repeat, e := g.ExecutePasskeyChange(p, plan.ID, "enroll-fixture")
	if e != nil || repeat.ID != job.ID {
		t.Fatal("idempotency", e)
	}
	a, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "new-login-browser")
	if e != nil {
		t.Fatal(e)
	}
	proof := pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	signed, e := g.FinishPasskeyLogin(context.Background(), a.ID, "new-login-browser", proof, "fresh-session")
	if e != nil || signed.Actor != p.Actor {
		t.Fatal("formal login", e)
	}
	if _, e = g.IssueManagementSession(signed); e != nil {
		t.Fatal(e)
	}
	devices, e := g.ReadPasskeys(p)
	if e != nil || len(devices.Devices) != 1 {
		t.Fatal(devices, e)
	}
	del, e := g.PreviewPasskeyDeletion(p, devices.Devices[0].ID, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecutePasskeyChange(p, del.ID, "delete-fixture"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.CurrentIdentity(signed); e == nil {
		t.Fatal("deleted credential session remains authoritative")
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "another-browser"); e == nil {
		t.Fatal("deleted credential login")
	}
	if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "password-recovery"); e != nil {
		t.Fatal("password recovery lost", e)
	}
	pub, _ := g.PublicState(p)
	raw, _ := json.Marshal(pub)
	if strings.Contains(string(raw), pkB64(id)) || strings.Contains(string(raw), "attestationObject") {
		t.Fatal("credential metadata public")
	}
}
func TestPasskeyEnrollmentRequiresIssuedSelfReauthAndLogoutBinding(t *testing.T) {
	g, p := pkGateway(t)
	if _, e := g.BeginPasskeyEnrollment(context.Background(), p, "wrong password", "Key", "bound"); e == nil {
		t.Fatal("no recent reauth")
	}
	unissued, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "native-not-issued")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.BeginPasskeyEnrollment(context.Background(), unissued, "synthetic persistent identity fixture", "Key", "bound"); e == nil {
		t.Fatal("unissued enrolled")
	}
	plan, _, _ := pkEnroll(t, g, p)
	g.RevokeAccountSession(p)
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "newsession")
	if e != nil {
		t.Fatal(e)
	}
	g.IssueManagementSession(other)
	if _, e = g.ExecutePasskeyChange(other, plan.ID, "wrong-session"); e == nil {
		t.Fatal("new session adopted old review")
	}
}
func TestPasskeyCounterUncertainSaveMintsNoSession(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g, p := pkGateway(t)
			plan, key, id := pkEnroll(t, g, p)
			if _, e := g.ExecutePasskeyChange(p, plan.ID, "fixture"); e != nil {
				t.Fatal(e)
			}
			a, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "bound-browser-secret")
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			signed, e := g.FinishPasskeyLogin(context.Background(), a.ID, "bound-browser-secret", pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5), "must-not-mint")
			if e == nil || signed.authority != nil || !g.state.WriteBlocked {
				t.Fatal("uncertain persistence issued session", e)
			}
		})
	}
}

func TestPasskeyConcurrentAssertionsCannotOverwriteCounterAndReopen(t *testing.T) {
	g, p := pkGateway(t)
	plan, key, id := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, plan.ID, "enroll"); e != nil {
		t.Fatal(e)
	}
	a, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "browser-secret-first")
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "browser-secret-other")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.FinishPasskeyLogin(context.Background(), a.ID, "browser-secret-first", pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5), "new-first"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.FinishPasskeyLogin(context.Background(), b.ID, "browser-secret-other", pkAssertion(t, key, id, b.Options.Response.Challenge.String(), "https://happy.example.test", 2, 5), "stale-second"); e == nil {
		t.Fatal("stale snapshot overwrote counter")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("schema27 reopened", e)
	}
	defer reopened.Close()
	if e = reopened.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); e != nil {
		t.Fatal(e)
	}
	a, e = reopened.BeginPasskeyLogin(context.Background(), "fixture-owner", "browser-after-restart")
	if e != nil {
		t.Fatal(e)
	}
	signed, e := reopened.FinishPasskeyLogin(context.Background(), a.ID, "browser-after-restart", pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 2, 5), "fresh-restarted")
	if e != nil || signed.Actor != p.Actor {
		t.Fatal("persisted formal credential login", e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	report := inspectRecoveryState(raw)
	if report.Schema != 27 || report.Format != "enrolled" {
		t.Fatal("valid schema27 inspector", report)
	}
}
func TestPasskeyLogoutAndBookChangeRejectPendingProof(t *testing.T) {
	for _, change := range []string{"logout", "book"} {
		t.Run(change, func(t *testing.T) {
			g, p := pkGateway(t)
			r, e := g.BeginPasskeyEnrollment(context.Background(), p, "synthetic persistent identity fixture", "Key", "browser-secret-binding")
			if e != nil {
				t.Fatal(e)
			}
			raw, _, _ := pkRegistration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 5)
			if change == "logout" {
				g.RevokeAccountSession(p)
			} else {
				plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Updated owner"}, "synthetic persistent identity fixture")
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.ExecuteAccountChange(p, plan.ID, "profile-change"); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = g.PreviewPasskeyEnrollment(context.Background(), p, r.ID, "browser-secret-binding", raw); e == nil {
				t.Fatal("old proof retained account authority")
			}
		})
	}
}
func TestPasskeyPrivateSchemaRejectsMissingAndAlias(t *testing.T) {
	g, p := pkGateway(t)
	plan, _, _ := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, plan.ID, "enroll"); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"missing", "null", "alias", "duplicate", "downgrade"} {
		t.Run(kind, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if e := json.Unmarshal(raw, &fields); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "missing":
				delete(fields, "passkeyData")
			case "null":
				fields["passkeyData"] = json.RawMessage("null")
			case "alias":
				fields["passkeyData"] = json.RawMessage(strings.Replace(string(fields["passkeyData"]), `"accountId":`, `"AccountID":`, 1))
			case "duplicate":
				fields["passkeyData"] = json.RawMessage(strings.Replace(string(fields["passkeyData"]), `"format":1`, `"format":1,"format":1`, 1))
			case "downgrade":
				fields["schema"] = json.RawMessage("3")
			}
			bad, _ := json.Marshal(fields)
			var state diskState
			if json.Unmarshal(bad, &state) == nil {
				t.Fatal("invalid passkey state accepted")
			}
		})
	}
}
func TestPasskeyOriginMigrationAndEpochRecoveryAreNotSilentLinks(t *testing.T) {
	g, p := pkGateway(t)
	plan, key, id := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, plan.ID, "enroll"); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if e = reopened.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test:8443", RPID: "happy.example.test"}); e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.BeginPasskeyLogin(context.Background(), "fixture-owner", "browser-secret-binding"); e == nil {
		t.Fatal("new origin silently trusted old credential")
	}
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "migration-password")
	if e != nil {
		t.Fatal(e)
	}
	reopened.IssueManagementSession(fresh)
	devices, e := reopened.ReadPasskeys(fresh)
	if e != nil || len(devices.Devices) != 1 || devices.Devices[0].Active {
		t.Fatal("old origin not disclosed inert", devices, e)
	}
	// Controlled recovery reducer rotates the epoch; no old assertion may resolve it.
	reopened.passkeyConfig = passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}
	reopened.passkeys.Close()
	reopened.passkeys, _ = passkey.New(reopened.passkeyConfig)
	a, e := reopened.BeginPasskeyLogin(context.Background(), "fixture-owner", "old-epoch-browser")
	if e != nil {
		t.Fatal(e)
	}
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("new synthetic recovery secret")
	if e != nil {
		t.Fatal(e)
	}
	book, e := reopened.state.Identity.RecoverOwner(p.Actor, reopened.state.Identity.Version(), verifier, strings.Repeat("a", 64))
	if e != nil {
		t.Fatal(e)
	}
	reopened.state.Identity = &book
	if _, e = reopened.FinishPasskeyLogin(context.Background(), a.ID, "old-epoch-browser", pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5), "must-not-return"); e == nil {
		t.Fatal("old epoch assertion linked recovered identity")
	}
}

func TestPasskeyNativeGrantSourceSurvivesConcurrentBeginBeforeIssue(t *testing.T) {
	g, p := pkGateway(t)
	plan, key, id := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, plan.ID, "enroll"); e != nil {
		t.Fatal(e)
	}
	a, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "first-browser-secret")
	if e != nil {
		t.Fatal(e)
	}
	native, e := g.FinishPasskeyLogin(context.Background(), a.ID, "first-browser-secret", pkAssertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5), "not-yet-issued")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.BeginPasskeyLogin(context.Background(), "fixture-owner", "other-browser-secret"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(native); e != nil {
		t.Fatal(e)
	}
	view, e := g.ReadPasskeys(p)
	if e != nil {
		t.Fatal(e)
	}
	del, e := g.PreviewPasskeyDeletion(p, view.Devices[0].ID, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecutePasskeyChange(p, del.ID, "delete"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.CurrentIdentity(native); e == nil {
		t.Fatal("concurrent begin dropped unissued native grant source, deleted-key session survived")
	}
}

func TestPasskeyPublicRegistrationMetadataDoesNotExpandSecretIntentBudget(t *testing.T) {
	g, p := pkGateway(t)
	r, e := g.BeginPasskeyEnrollment(context.Background(), p, "synthetic persistent identity fixture", "Large public metadata", "browser-secret-binding")
	if e != nil {
		t.Fatal(e)
	}
	raw, _, _ := pkRegistration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	var v map[string]any
	json.Unmarshal(raw, &v)
	response := v["response"].(map[string]any)
	cd, _ := base64.RawURLEncoding.DecodeString(response["clientDataJSON"].(string))
	var c map[string]any
	json.Unmarshal(cd, &c)
	c["nonSecretPadding"] = strings.Repeat("x", 2200)
	cd, _ = json.Marshal(c)
	response["clientDataJSON"] = pkB64(cd)
	raw, _ = json.Marshal(v)
	plan, e := g.PreviewPasskeyEnrollment(context.Background(), p, r.ID, "browser-secret-binding", raw)
	if e != nil {
		t.Fatal("public verified metadata was placed into limited secret envelope", e)
	}
	if _, e = g.ExecutePasskeyChange(p, plan.ID, "enroll-public-metadata"); e != nil {
		t.Fatal(e)
	}
}

func TestPasskeyPublicTupleUsesSameProcessActorEverywhere(t *testing.T) {
	g, p := pkGateway(t)
	plan, _, _ := pkEnroll(t, g, p)
	want := g.pseudonym("actor", p.Actor)
	if plan.Actor != want {
		t.Fatal("review actor cannot match original public receipt discovery")
	}
	job, e := g.ExecutePasskeyChange(p, plan.ID, "actor-tuple")
	if e != nil {
		t.Fatal(e)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := g.PasskeyReceipt(p, job.ID)
	if e != nil {
		t.Fatal(e)
	}
	repeat, e := g.ExecutePasskeyChange(p, plan.ID, "actor-tuple")
	if e != nil {
		t.Fatal(e)
	}
	for _, j := range []Job{job, receipt, repeat, state.Jobs[len(state.Jobs)-1]} {
		if j.Actor != want || j.PlanID != plan.ID || j.Digest != plan.Digest || j.Key != "" {
			t.Fatal("public tuples disagree or expose key")
		}
	}
	if g.state.Jobs[len(g.state.Jobs)-1].Actor != p.Actor {
		t.Fatal("private owner identity lost")
	}
	private := g.passkeyPlans[plan.ID].plan
	if private.Actor != p.Actor || private.Digest != plan.Digest {
		t.Fatal("public projection mutated private review")
	}
	originalDigest := private.Digest
	private.Digest = ""
	canonical, _ := json.Marshal(private)
	hash := sha256.Sum256(canonical)
	if originalDigest != hex.EncodeToString(hash[:]) {
		t.Fatal("original private approval digest changed")
	}
}
