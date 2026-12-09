package core

import (
	"bytes"
	"context"
	"testing"

	"happy.local/happy/internal/passkey"
)

func TestPasskeySelectiveDeletionKeepsSiblingCredentialAndSession(t *testing.T) {
	ctx := context.Background()
	g, owner := pkGateway(t)
	planA, keyA, idA := pkEnroll(t, g, owner)
	if job, err := g.ExecutePasskeyChange(owner, planA.ID, "selective-enroll-a"); err != nil || job.Status != "succeeded" {
		t.Fatal("first enrollment", job, err)
	}
	planB, keyB, idB := pkEnroll(t, g, owner)
	if job, err := g.ExecutePasskeyChange(owner, planB.ID, "selective-enroll-b"); err != nil || job.Status != "succeeded" {
		t.Fatal("sibling enrollment", job, err)
	}
	if planA.DeviceID == planB.DeviceID || bytes.Equal(idA, idB) {
		t.Fatal("expected independent credential and device identifiers")
	}
	const origin = "https://happy.example.test"
	a, err := g.BeginPasskeyLogin(ctx, "fixture-owner", "family-browser-a")
	if err != nil {
		t.Fatal(err)
	}
	ownerA, err := g.FinishPasskeyLogin(ctx, a.ID, "family-browser-a",
		pkAssertion(t, keyA, idA, a.Options.Response.Challenge.String(), origin, 1, 5), "family-session-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.IssueManagementSession(ownerA); err != nil {
		t.Fatal(err)
	}
	b, err := g.BeginPasskeyLogin(ctx, "fixture-owner", "family-browser-b")
	if err != nil {
		t.Fatal(err)
	}
	ownerB, err := g.FinishPasskeyLogin(ctx, b.ID, "family-browser-b",
		pkAssertion(t, keyB, idB, b.Options.Response.Challenge.String(), origin, 1, 5), "family-session-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.IssueManagementSession(ownerB); err != nil {
		t.Fatal(err)
	}
	pendingA, err := g.BeginPasskeyLogin(ctx, "fixture-owner", "family-browser-a-pending")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := g.PreviewPasskeyDeletion(owner, planA.DeviceID, "synthetic persistent identity fixture")
	if err != nil || plan.DeviceID != planA.DeviceID {
		t.Fatal("review did not bind exact first credential", err)
	}
	for _, session := range []Principal{ownerA, ownerB} {
		if _, err := g.CurrentIdentity(session); err != nil {
			t.Fatal("preview retired a session", err)
		}
	}
	job, err := g.ExecutePasskeyChange(owner, plan.ID, "family-revoke-a")
	if err != nil || job.Status != "succeeded" {
		t.Fatal("exact deletion failed", job, err)
	}
	if _, err := g.FinishPasskeyLogin(ctx, pendingA.ID, "family-browser-a-pending",
		pkAssertion(t, keyA, idA, pendingA.Options.Response.Challenge.String(), origin, 2, 5), "family-session-late-a"); err == nil {
		t.Fatal("previously pending assertion stayed valid after retirement")
	}
	if _, err := g.CurrentIdentity(ownerA); err == nil {
		t.Fatal("first session survived its credential retirement")
	}
	for _, session := range []Principal{owner, ownerB} {
		if _, err := g.CurrentIdentity(session); err != nil {
			t.Fatal("unrelated session was retired", err)
		}
	}

	path := g.path
	g.Close()
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.ConfigurePasskeys(passkey.Config{Origin: origin, RPID: "happy.example.test"}); err != nil {
		t.Fatal(err)
	}
	re, err := reopened.BeginPasskeyLogin(ctx, "fixture-owner", "family-browser-reopened")
	if err != nil {
		t.Fatal(err)
	}
	allowed := re.Options.Response.AllowedCredentials
	if len(allowed) != 1 || !bytes.Equal(allowed[0].CredentialID, idB) {
		t.Fatal("reopened browser options omitted surviving key or included retired key")
	}
	surviving, err := reopened.FinishPasskeyLogin(ctx, re.ID, "family-browser-reopened",
		pkAssertion(t, keyB, idB, re.Options.Response.Challenge.String(), origin, 2, 5), "family-session-reopened")
	if err != nil || surviving.Actor != owner.Actor {
		t.Fatal("surviving key could not log in after reopen", err)
	}
	if _, err := reopened.IssueManagementSession(surviving); err != nil {
		t.Fatal(err)
	}
	view, err := reopened.ReadPasskeys(surviving)
	if err != nil || len(view.Devices) != 1 || view.Devices[0].ID != planB.DeviceID {
		t.Fatal("readback did not preserve exactly surviving registered key", err)
	}
}
