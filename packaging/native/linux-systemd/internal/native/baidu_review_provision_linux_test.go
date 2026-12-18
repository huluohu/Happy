package native

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path"
	"testing"
)

func TestBaiduProvisionVerifiesExternalProofAndTarget(t *testing.T) {
	r, o, pins, approval, testSigner := baiduOwnedOptInFixture(t)
	ordinary, err := RenderUnit(r, o)
	if err != nil {
		t.Fatal(err)
	}
	receipt := InstallationReceipt{InstallID: pins.InstallID, Owner: o, Release: releaseIdentity(r), UnitSHA256: digest(ordinary)}
	keys, err := json.Marshal(baiduSelectedRootPinsV1{Format: "happy-native-baidu-root-pins-v1",
		Signer: hex.EncodeToString(pins.Signer[:]), ManagerSHA: pins.ManagerSHA, QualificationSHA: pins.QualificationSHA})
	if err != nil {
		t.Fatal(err)
	}
	review, signature := baiduSignOptIn(t, approval, testSigner)
	wire, err := encodeBaiduReviewBundle(baiduReviewBundle{Pins: keys, Approval: review, Signature: signature})
	if err != nil {
		t.Fatal(err)
	}
	got, decodedPins, err := decodeBaiduReviewBundle(wire, digest(wire), digest(pins.Signer[:]))
	if err != nil || decodedPins.ManagerSHA != pins.ManagerSHA || !bytes.Equal(got.Signature, signature) {
		t.Fatal("exact independently signed-input container could not be read")
	}
	if _, err := bindBaiduInstalledOptIn(r, receipt, got.Pins, got.Approval, got.Signature); err != nil {
		t.Fatal("valid bundle did not authorize the exact fixture installation", err)
	}
	for _, p := range [][2]string{{digest(wire), digest([]byte("unrelated issuer"))}, {digest([]byte("different bundle")), digest(pins.Signer[:])}} {
		if _, _, err := decodeBaiduReviewBundle(wire, p[0], p[1]); err == nil {
			t.Fatal("wrong independently supplied fingerprint was accepted")
		}
	}
	receipt.InstallID = "different-install"
	if _, err := bindBaiduInstalledOptIn(r, receipt, got.Pins, got.Approval, got.Signature); err == nil {
		t.Fatal("a valid signature for another installation was accepted")
	}
}

func TestBaiduProvisionProofFilesDoNotOverwriteAndPermitExactRetry(t *testing.T) {
	f := newFakeFS(t)
	c := &ownedCustody{fs: f, paths: ProductionPaths()}
	review := baiduReviewBundle{Pins: []byte("fixture-pins"), Approval: []byte("fixture-review"), Signature: []byte("fixture-signature")}
	ready := func() error { return nil }
	absent := func(name string) bool {
		_, e := f.Stat(path.Join(c.paths.Control, name))
		return errors.Is(e, os.ErrNotExist)
	}
	if changed, err := publishBaiduReviewFiles(c, review, func() error { return errors.New("lost stopped admission") }); err == nil || changed {
		t.Fatal("published files after losing stopped admission", changed, err)
	}
	signaturePath := path.Join(c.paths.Control, baiduSelectedSignature)
	if err := atomicBytes(f, signaturePath, []byte("other-signature"), 0600, false); err != nil {
		t.Fatal(err)
	}
	if changed, err := publishBaiduReviewFiles(c, review, ready); err == nil || changed || !absent(baiduSelectedReviewPins) || !absent(baiduSelectedReview) {
		t.Fatal("a late conflicting signature caused partial replacement", changed, err)
	}
	if err := f.Remove(signaturePath, false); err != nil {
		t.Fatal(err)
	}
	f.fail, f.failPath = "rename", "/"+baiduSelectedReview
	if changed, err := publishBaiduReviewFiles(c, review, ready); !changed || !errors.Is(err, ErrOutcomeUnknown) ||
		absent(baiduSelectedReviewPins) || !absent(baiduSelectedSignature) {
		t.Fatal("interrupted import did not preserve a retryable exact prefix", changed, err)
	}
	f.fail, f.failPath = "", ""
	if changed, err := publishBaiduReviewFiles(c, review, ready); err != nil || !changed {
		t.Fatal("could not finish missing records from the same review", changed, err)
	}
	if changed, err := publishBaiduReviewFiles(c, review, ready); err != nil || changed {
		t.Fatal("identical repeat was not read-only", changed, err)
	}
}

func TestBaiduOfflineIssuerRoundTripsToStoppedTargetProof(t *testing.T) {
	r, o, pins, expected, issuer := baiduOwnedOptInFixture(t)
	ordinary, err := RenderUnit(r, o)
	if err != nil {
		t.Fatal(err)
	}
	installed := InstallationReceipt{InstallID: pins.InstallID, Owner: o, Release: releaseIdentity(r), UnitSHA256: digest(ordinary)}
	proposal, err := buildBaiduReviewProposal(r, installed, pins.ManagerSHA, pins.QualificationSHA,
		[]byte(baiduSyntheticManagedProfile), []byte(baiduSyntheticManagedKey))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := BaiduReviewSigningInput(proposal)
	if err != nil || !bytes.Equal(payload, baiduManagedApprovalSigningBytes(proposal)) {
		t.Fatal("wrong signing domain or proposal bytes")
	}
	if _, err := BaiduReviewSigningInput(append(bytes.Clone(proposal), '\n')); err == nil {
		t.Fatal("accepted noncanonical signing input")
	}
	// The real packer only receives the public key and detached signature.
	signature := ed25519.Sign(issuer, payload)
	pub := hex.EncodeToString(pins.Signer[:])
	if _, err := PackBaiduManagedReview(proposal, pub, hex.EncodeToString(signature[:len(signature)-1])); err == nil {
		t.Fatal("packed truncated signature")
	}
	wrong := bytes.Clone(signature)
	wrong[0] ^= 1
	if _, err := PackBaiduManagedReview(proposal, pub, hex.EncodeToString(wrong)); err == nil {
		t.Fatal("packed wrong signature")
	}
	raw, err := PackBaiduManagedReview(proposal, pub, hex.EncodeToString(signature))
	if err != nil {
		t.Fatal(err)
	}
	bundle, _, err := decodeBaiduReviewBundle(raw, digest(raw), digest(pins.Signer[:]))
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeFS(t)
	c := &ownedCustody{fs: f, paths: ProductionPaths()}
	if changed, err := publishBaiduReviewFiles(c, bundle, func() error { return nil }); err != nil || !changed {
		t.Fatalf("owned stopped fixture could not provision the externally signed bundle: %v", err)
	}
	adoptedPins, _, p := readBaiduSelectedProof(c, baiduSelectedReviewPins, 512)
	adoptedReview, _, a := readBaiduSelectedProof(c, baiduSelectedReview, 8192)
	adoptedSig, _, s := readBaiduSelectedProof(c, baiduSelectedSignature, ed25519.SignatureSize)
	bound, err := bindBaiduInstalledOptIn(r, installed, adoptedPins, adoptedReview, adoptedSig)
	if err != nil || p != nil || a != nil || s != nil || bound.approval != expected {
		t.Fatal("deployed proof did not round-trip to the existing selected-start verifier")
	}
}
