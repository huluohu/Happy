package native

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestBaiduReviewProposalRoundTripsThroughExistingReviewVerifier(t *testing.T) {
	r, o, pins, existing, fixtureSigner := baiduOwnedOptInFixture(t)
	ordinary, err := RenderUnit(r, o)
	if err != nil {
		t.Fatal(err)
	}
	installed := InstallationReceipt{InstallID: pins.InstallID, Owner: o, Release: releaseIdentity(r), UnitSHA256: digest(ordinary)}
	profile, appKey := []byte(baiduSyntheticManagedProfile), []byte(baiduSyntheticManagedKey)
	want, _ := baiduSignOptIn(t, existing, fixtureSigner)
	proposal, err := buildBaiduReviewProposal(r, installed, pins.ManagerSHA, pins.QualificationSHA, profile, appKey)
	if err != nil || !bytes.Equal(want, proposal) || bytes.Contains(proposal, appKey) || bytes.Contains(proposal, profile) {
		t.Fatal("invalid canonical unsigned proposal")
	}
	// The production builder returns no signature. Only this owned test
	// fixture plays the role of the separately trusted issuer.
	sig := ed25519.Sign(fixtureSigner, baiduManagedApprovalSigningBytes(proposal))
	review, err := verifyBaiduManagedOptIn(r, o, pins, proposal, sig)
	if err != nil || review.approval != existing {
		t.Fatal("proposal did not match existing approval semantics")
	}
	if _, err := verifyBaiduManagedOptIn(r, o, pins, proposal, nil); err == nil {
		t.Fatal("unsigned proposal was treated as authorization")
	}

	reject := func(label string, receipt InstallationReceipt, manager, qualifier string, profile, key []byte) {
		t.Helper()
		if raw, err := buildBaiduReviewProposal(r, receipt, manager, qualifier, profile, key); err == nil || raw != nil {
			t.Errorf("accepted %s", label)
		}
	}
	bad := installed
	bad.RetainedData = true
	reject("retained installation", bad, pins.ManagerSHA, pins.QualificationSHA, profile, appKey)
	bad = installed
	bad.UnitSHA256 = existing.UnitSHA
	reject("already selected managed unit", bad, pins.ManagerSHA, pins.QualificationSHA, profile, appKey)
	bad = installed
	bad.Release = ReleaseIdentity{}
	reject("a different release", bad, pins.ManagerSHA, pins.QualificationSHA, profile, appKey)
	reject("missing manager pin", installed, "", pins.QualificationSHA, profile, appKey)
	reject("missing qualification pin", installed, pins.ManagerSHA, "", profile, appKey)
	reject("key not separate", installed, pins.ManagerSHA, pins.QualificationSHA, profile, profile)
	reject("unexpected write options", installed, pins.ManagerSHA, pins.QualificationSHA,
		[]byte(`{"version":1,"clientId":"ownedTest","folder":"/approved","callback":"http://127.0.0.1:39589/baidu/callback","uploadJournal":"unapproved"}`), appKey)
}
