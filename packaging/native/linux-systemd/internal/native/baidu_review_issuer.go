package native

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
)

const BaiduReviewProposalMax = 8192

func parseBaiduReviewProposal(raw []byte) (baiduManagedApprovalV1, error) {
	var proposal baiduManagedApprovalV1
	if decodeClosed(raw, BaiduReviewProposalMax, &proposal) != nil {
		return baiduManagedApprovalV1{}, errBaiduManagedOptInRefused
	}
	canonical, err := json.Marshal(proposal)
	if err != nil || !bytes.Equal(canonical, raw) || proposal.Format != baiduManagedApprovalFormat ||
		!validID(proposal.InstallID) || proposal.UID == 0 || proposal.GID == 0 ||
		!gitPattern.MatchString(proposal.SourceCommit) || !gitPattern.MatchString(proposal.SourceTree) ||
		proposal.ReleaseID != "candidate-https-v2-"+proposal.SourceCommit ||
		proposal.ReadOnlyQualification != baiduManagedQualification || proposal.ProfileSHA == proposal.AppKeySHA {
		return baiduManagedApprovalV1{}, errBaiduManagedOptInRefused
	}
	for _, pin := range []string{proposal.ManifestSHA, proposal.ManagerSHA, proposal.LauncherSHA, proposal.ProductSHA,
		proposal.UnitSHA, proposal.ProfileSHA, proposal.AppKeySHA, proposal.QualificationSHA} {
		if !baiduManagedDigestValid(pin) {
			return baiduManagedApprovalV1{}, errBaiduManagedOptInRefused
		}
	}
	return proposal, nil
}

// BaiduReviewSigningInput exports the existing domain-separated bytes. It
// has no private key or access to an installation.
func BaiduReviewSigningInput(raw []byte) ([]byte, error) {
	if _, err := parseBaiduReviewProposal(raw); err != nil {
		return nil, err
	}
	return baiduManagedApprovalSigningBytes(raw), nil
}

// PackBaiduManagedReview checks an externally supplied signature. The
// destination still requires its independently trusted signer fingerprint
// and rechecks the exact release, manager and credential material.
func PackBaiduManagedReview(raw []byte, publicHex, signatureHex string) ([]byte, error) {
	proposal, err := parseBaiduReviewProposal(raw)
	if err != nil || len(publicHex) != 2*ed25519.PublicKeySize || len(signatureHex) != 2*ed25519.SignatureSize {
		return nil, errBaiduManagedOptInRefused
	}
	key, ke := hex.DecodeString(publicHex)
	sig, se := hex.DecodeString(signatureHex)
	if ke != nil || se != nil || hex.EncodeToString(key) != publicHex || hex.EncodeToString(sig) != signatureHex ||
		[ed25519.PublicKeySize]byte(key) == ([ed25519.PublicKeySize]byte{}) ||
		!ed25519.Verify(ed25519.PublicKey(key), baiduManagedApprovalSigningBytes(raw), sig) {
		return nil, errBaiduManagedOptInRefused
	}
	pins, err := json.Marshal(baiduSelectedRootPinsV1{Format: "happy-native-baidu-root-pins-v1",
		Signer: publicHex, ManagerSHA: proposal.ManagerSHA, QualificationSHA: proposal.QualificationSHA})
	if err != nil {
		return nil, err
	}
	return encodeBaiduReviewBundle(baiduReviewBundle{Pins: pins, Approval: raw, Signature: sig})
}
