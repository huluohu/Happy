package native

import (
	"encoding/json"

	"happy.local/happy/internal/cloudstorage"
)

// Build the same closed, canonical payload the existing independent-review
// verifier already consumes. A proposal is not a pin, signature or grant.
func buildBaiduReviewProposal(r Release, receipt InstallationReceipt, manager, qualification string, profile, key []byte) ([]byte, error) {
	ordinary, err := RenderUnit(r, receipt.Owner)
	if err != nil || receipt.RetainedData || !validID(receipt.InstallID) ||
		receipt.Release != releaseIdentity(r) || receipt.UnitSHA256 != digest(ordinary) ||
		!baiduManagedDigestValid(manager) || !baiduManagedDigestValid(qualification) {
		return nil, errBaiduManagedOptInRefused
	}
	selected, err := renderBaiduManagedOptInUnit(r, receipt.Owner)
	if err != nil {
		return nil, err
	}
	profileSHA, keySHA := digest(profile), digest(key)
	if profileSHA == keySHA {
		return nil, errBaiduManagedOptInRefused
	}
	if _, err := cloudstorage.DecodeBaiduManagedReadOnlyMaterial(profile, key, profileSHA, keySHA); err != nil {
		return nil, errBaiduManagedOptInRefused
	}
	return json.Marshal(baiduManagedApprovalV1{
		Format: baiduManagedApprovalFormat, InstallID: receipt.InstallID, UID: receipt.Owner.UID, GID: receipt.Owner.GID,
		ReleaseID: r.ID, SourceCommit: r.Manifest.SourceCommit, SourceTree: r.Manifest.SourceTree,
		ManifestSHA: r.ManifestSHA256, ManagerSHA: manager, LauncherSHA: r.HelperSHA256, ProductSHA: r.BinarySHA256,
		UnitSHA: digest(selected), ProfileSHA: profileSHA, AppKeySHA: keySHA,
		ReadOnlyQualification: baiduManagedQualification, QualificationSHA: qualification,
	})
}
