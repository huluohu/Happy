package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const deviceFixtureBrowser = "synthetic-owned-new-device-browser"

func devicePendingGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, p := pkGateway(t)
	if e := g.ConfigureDeviceAuthorization(); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func deviceReadyPending(t *testing.T, g *Gateway) (DeviceRequestStatus, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	begin, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Owned new device", deviceFixtureBrowser)
	if e != nil {
		t.Fatal(e)
	}
	raw, key, id := pkRegistration(t, begin.Registration.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	proving, e := g.FinishDeviceRegistration(context.Background(), begin.RequestID, deviceFixtureBrowser, raw)
	if e != nil {
		t.Fatal(e)
	}
	proof := pkAssertion(t, key, id, proving.Assertion.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	ready, e := g.FinishDeviceProof(context.Background(), begin.RequestID, deviceFixtureBrowser, proof)
	if e != nil {
		t.Fatal(e)
	}
	return ready, key, id
}
func TestDevicePendingProofNeverGrantsOrdinaryLoginOrSession(t *testing.T) {
	g, p := devicePendingGateway(t)
	before := len(g.sessionAuthorities)
	ready, _, id := deviceReadyPending(t, g)
	if ready.State != "ready" || len(ready.Code) != 14 || len(ready.KeyDigest) != 64 {
		t.Fatal("no exact reviewable key proof", ready)
	}
	if g.state.Passkeys != nil || len(g.sessionAuthorities) != before {
		t.Fatal("pending changed persisted credentials/session authority")
	}
	if _, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "ordinary-unapproved-browser"); e == nil {
		t.Fatal("unapproved candidate admitted to ordinary login")
	}
	status, e := g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser)
	if e != nil || status.State != "ready" || status.Code != ready.Code {
		t.Fatal(status, e)
	}
	if _, e = g.ReadDeviceRequest(ready.RequestID, "foreign-device-browser-binding"); e == nil {
		t.Fatal("unbound pending data leaked")
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(state)
	if strings.Contains(string(raw), ready.Code) || strings.Contains(string(raw), pkB64(id)) || strings.Contains(string(raw), ready.KeyDigest) {
		t.Fatal("pending key/code entered public State")
	}
	if g.state.Schema == 32 {
		t.Fatal("unapproved request changed persistent schema")
	}
}
func TestDevicePendingWrongKeyAndReplayCannotBecomeReady(t *testing.T) {
	g, _ := devicePendingGateway(t)
	begin, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Owned device", deviceFixtureBrowser)
	if e != nil {
		t.Fatal(e)
	}
	raw, _, id := pkRegistration(t, begin.Registration.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	proving, e := g.FinishDeviceRegistration(context.Background(), begin.RequestID, deviceFixtureBrowser, raw)
	if e != nil {
		t.Fatal(e)
	}
	wrong, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	proof := pkAssertion(t, wrong, id, proving.Assertion.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	if _, e = g.FinishDeviceProof(context.Background(), begin.RequestID, deviceFixtureBrowser, proof); e == nil {
		t.Fatal("arbitrary registration public key became ready without private possession")
	}
	if _, e = g.FinishDeviceProof(context.Background(), begin.RequestID, deviceFixtureBrowser, proof); e == nil {
		t.Fatal("one-time failed challenge replayed")
	}
	ready, key, id := deviceReadyPending(t, g)
	if _, e = g.FinishDeviceProof(context.Background(), ready.RequestID, deviceFixtureBrowser, pkAssertion(t, key, id, "replayed-not-current", "https://happy.example.test", 2, 5)); e == nil {
		t.Fatal("ready request reused proof challenge")
	}
}
func TestDevicePendingDisabledExpiryAndCloseFailClosed(t *testing.T) {
	g, _ := pkGateway(t)
	if _, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Device", deviceFixtureBrowser); e == nil {
		t.Fatal("default enabled")
	}
	if e := g.ConfigureDeviceAuthorization(); e != nil {
		t.Fatal(e)
	}
	ready, _, _ := deviceReadyPending(t, g)
	actualNow := g.now
	g.mu.Lock()
	g.now = func() time.Time { return actualNow().Add(3 * time.Minute) }
	g.mu.Unlock()
	if _, e := g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser); e == nil {
		t.Fatal("expired request returned correlation data")
	}
	g.Close()
	if _, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Device", deviceFixtureBrowser); e == nil {
		t.Fatal("closed runtime admitted request")
	}
}

func TestDevicePendingForeignBrowserCannotConsumeLegitimateCeremony(t *testing.T) {
	g, _ := devicePendingGateway(t)
	begin, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Owned device", deviceFixtureBrowser)
	if e != nil {
		t.Fatal(e)
	}
	raw, key, id := pkRegistration(t, begin.Registration.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	if _, e = g.FinishDeviceRegistration(context.Background(), begin.RequestID, "foreign-device-browser-binding", raw); e == nil {
		t.Fatal("foreign ticket consumed registration")
	}
	proving, e := g.FinishDeviceRegistration(context.Background(), begin.RequestID, deviceFixtureBrowser, raw)
	if e != nil {
		t.Fatal("foreign ticket destroyed valid request", e)
	}
	proof := pkAssertion(t, key, id, proving.Assertion.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	if _, e = g.FinishDeviceProof(context.Background(), begin.RequestID, "foreign-device-browser-binding", proof); e == nil {
		t.Fatal("foreign ticket consumed private-key proof")
	}
	if _, e = g.FinishDeviceProof(context.Background(), begin.RequestID, deviceFixtureBrowser, proof); e != nil {
		t.Fatal("legitimate proof lost", e)
	}
}
func TestDevicePendingSameAccountAdmissionBudgetAndCancellation(t *testing.T) {
	g, _ := devicePendingGateway(t)
	requests := []DeviceRegistration{}
	for i := 0; i < 4; i++ {
		r, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Bounded device", deviceFixtureBrowser)
		if e != nil {
			t.Fatal(e)
		}
		requests = append(requests, r)
	}
	if _, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Overflow", deviceFixtureBrowser); e == nil {
		t.Fatal("same username unbounded pending")
	}
	g.CancelDeviceRequest(requests[0].RequestID, "foreign-device-browser-binding")
	if _, e := g.ReadDeviceRequest(requests[0].RequestID, deviceFixtureBrowser); e != nil {
		t.Fatal("foreign browser canceled request")
	}
	g.CancelDeviceRequest(requests[0].RequestID, deviceFixtureBrowser)
	if _, e := g.ReadDeviceRequest(requests[0].RequestID, deviceFixtureBrowser); e == nil {
		t.Fatal("canceled request still exposes correlation")
	}
	if _, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "New slot", deviceFixtureBrowser); e != nil {
		t.Fatal("cancel did not release slot", e)
	}
	for i := 0; i < 32; i++ {
		g.BeginDeviceAuthorization(context.Background(), "unknown-synthetic-account", "No enumeration", deviceFixtureBrowser)
	}
	g.mu.Lock()
	count := g.deviceIdentity.admitted
	pending := len(g.deviceIdentity.pending)
	g.mu.Unlock()
	if count != 32 || pending != 4 {
		t.Fatal("failed account probes unbounded", count, pending)
	}
}

func TestDevicePendingRegistrationDoesNotDisclosePrivateProfileName(t *testing.T) {
	g, p := devicePendingGateway(t)
	account, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		t.Fatal(e)
	}
	begin, e := g.BeginDeviceAuthorization(context.Background(), "fixture-owner", "Unapproved device", deviceFixtureBrowser)
	if e != nil {
		t.Fatal(e)
	}
	if begin.Registration.Options.Response.User.DisplayName == account.DisplayName {
		t.Fatal("unapproved registration disclosed private account profile")
	}
}

func TestDevicePendingSurvivesUnrelatedPrimaryLoginButNotAccountChange(t *testing.T) {
	g, p := devicePendingGateway(t)
	plan, key, id := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, plan.ID, "primary-enrollment"); e != nil {
		t.Fatal(e)
	}
	ready, _, _ := deviceReadyPending(t, g)
	login, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "primary-owner-normal-login")
	if e != nil {
		t.Fatal(e)
	}
	principal, e := g.FinishPasskeyLogin(context.Background(), login.ID, "primary-owner-normal-login", pkAssertion(t, key, id, login.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5), NewID())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(principal); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser); e != nil {
		t.Fatal("ordinary counter update destroyed unprivileged request", e)
	}
	if _, e = g.ReadDeviceRequest(ready.RequestID, "foreign-device-browser-binding"); e == nil {
		t.Fatal("normal login removed original browser binding")
	}
	if _, e = g.FinishDeviceProof(context.Background(), ready.RequestID, deviceFixtureBrowser, []byte(`{}`)); e == nil {
		t.Fatal("counter update revived consumed proof")
	}
	review, e := g.PreviewDeviceAuthorization(principal, ready.Code, g.now().UTC().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	second, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "another-primary-login")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.FinishPasskeyLogin(context.Background(), second.ID, "another-primary-login", pkAssertion(t, key, id, second.Options.Response.Challenge.String(), "https://happy.example.test", 2, 5), NewID()); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDeviceChange(principal, review.ID, "k-"+strings.Repeat("c", 32)); e == nil {
		t.Fatal("old approval survived exact PV fence")
	}
	if _, e = g.PreviewDeviceAuthorization(principal, ready.Code, g.now().UTC().Add(time.Hour)); e != nil {
		t.Fatal("valid candidate cannot receive fresh exact-PV review", e)
	}
	change, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Changed owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, change.ID, "changed-owner-profile"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadDeviceRequest(ready.RequestID, deviceFixtureBrowser); e == nil {
		t.Fatal("identity change retained old pending proof")
	}
}
func TestDevicePendingCancelReportsPersistentApprovalAndCannotUndoGrant(t *testing.T) {
	g, p := devicePendingGateway(t)
	ready, _, _ := deviceReadyPending(t, g)
	if _, e := g.CancelDeviceRequestWithStatus(ready.RequestID, "foreign-device-browser-binding"); e == nil {
		t.Fatal("foreign cancel")
	}
	cancelled, e := g.CancelDeviceRequestWithStatus(ready.RequestID, deviceFixtureBrowser)
	if e != nil || cancelled.State != "cancelled" || cancelled.Code != "" || cancelled.KeyDigest != "" {
		t.Fatal(cancelled, e)
	}
	if _, e = g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour)); e == nil {
		t.Fatal("cancelled request approved")
	}
	ready, _, _ = deviceReadyPending(t, g)
	review, e := g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDeviceChange(p, review.ID, "k-"+strings.Repeat("a", 32)); e != nil {
		t.Fatal(e)
	}
	late, e := g.CancelDeviceRequestWithStatus(ready.RequestID, deviceFixtureBrowser)
	if e != nil || late.State != "approved" {
		t.Fatal("late cancel falsely denied accepted grant", late, e)
	}
	view, e := g.ReadDeviceAuthorizations(p)
	if e != nil || len(view.Devices) != 1 || !view.Devices[0].Active {
		t.Fatal("cancel rolled back accepted grant", view, e)
	}
}
