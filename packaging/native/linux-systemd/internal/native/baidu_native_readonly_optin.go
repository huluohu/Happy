package native

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path"
	"strings"

	"happy.local/happy/internal/cloudstorage"
)

const (
	baiduManagedApprovalFormat = "happy-native-baidu-readonly-approval-v1"
	baiduManagedApprovalDomain = "Happy native Baidu managed read-only approval v1\x00"
	baiduManagedQualification  = "happy-native-baidu-launcher-runtime-v1"
	baiduManagedProfileLoad    = "LoadCredential=baidu-profile:/etc/happy/credentials/baidu/profile.json"
	baiduManagedKeyLoad        = "LoadCredential=baidu-app-key:/etc/happy/credentials/baidu/app-key"
)

var errBaiduManagedOptInRefused = errors.New("baidu_managed_opt_in_refused")

// Not a Manifest or Activation schema change. The ordinary ABI2 HTTPS
// renderer and verification remain exactly as before.
type baiduManagedApprovalV1 struct {
	Format                string `json:"format"`
	InstallID             string `json:"installId"`
	UID                   uint32 `json:"uid"`
	GID                   uint32 `json:"gid"`
	ReleaseID             string `json:"releaseId"`
	SourceCommit          string `json:"sourceCommit"`
	SourceTree            string `json:"sourceTree"`
	ManifestSHA           string `json:"manifestSha256"`
	ManagerSHA            string `json:"managerSha256"`
	LauncherSHA           string `json:"launcherSha256"`
	ProductSHA            string `json:"productSha256"`
	UnitSHA               string `json:"unitSha256"`
	ProfileSHA            string `json:"profileSha256"`
	AppKeySHA             string `json:"appKeySha256"`
	ReadOnlyQualification string `json:"runtimeQualification"`
	QualificationSHA      string `json:"runtimeQualificationSha256"`
}

// Independently provisioned root pins from the separately reviewed
// installation. Nothing derives these values from the signed document,
// service, env, bundle, self-asserted hashes or callback requests.
type baiduManagedReviewPins struct {
	Signer           [ed25519.PublicKeySize]byte
	InstallID        string
	UID, GID         uint32
	QualificationSHA string
	ManagerSHA       string
}

type baiduManagedReviewedUnit struct {
	unit      []byte
	policySHA string
	approval  baiduManagedApprovalV1
}

func baiduManagedDigestValid(s string) bool {
	return hashPattern.MatchString(s) && s != strings.Repeat("0", 64)
}

func baiduManagedApprovalSigningBytes(raw []byte) []byte {
	return append([]byte(baiduManagedApprovalDomain), raw...)
}

// A held projection only. Do not install it or bind it to ordinary RenderUnit.
// Both fixed commands are part of the separately qualified launcher ABI;
// stock binaries do not support either. It intentionally has no boot target.
func renderBaiduManagedOptInUnit(r Release, o Owner) ([]byte, error) {
	if r.Manifest.Format != restartHTTPSManifest || r.Manifest.CLIProfile != restartHTTPSCLI ||
		r.Manifest.AdapterABI != 2 || r.Manifest.ReleaseSequence != 1 || len(r.Manifest.UpgradeFrom) != 0 {
		return nil, errBaiduManagedOptInRefused
	}
	normal, e := RenderUnit(r, o)
	if e != nil {
		return nil, errBaiduManagedOptInRefused
	}
	u := string(normal)
	helper := path.Join(r.Directory, "happy-native")
	pre := "\nExecStartPre=" + helper + " service-check\n"
	start := "\nExecStart=" + strings.Join(serviceArguments(r), " ") + "\n"
	install := "\n[Install]\nWantedBy=multi-user.target\n"
	if strings.Count(u, pre) != 1 || strings.Count(u, start) != 1 || !strings.HasSuffix(u, install) {
		return nil, errBaiduManagedOptInRefused
	}
	u = strings.Replace(u, pre, "\nExecStartPre="+helper+" baidu-managed-service-check\n", 1)
	u = strings.Replace(u, start, "\n"+baiduManagedProfileLoad+"\n"+baiduManagedKeyLoad+"\nExecStart="+path.Join(r.Directory, "happy")+" baidu-managed-start\n", 1)
	u = strings.TrimSuffix(u, install)
	return []byte(u + "\n"), nil
}

// The launcher/runtime qualification is not inferred from an artifact's
// presence, ordinary build success, release metadata or fixture signatures.
func verifyBaiduManagedOptIn(r Release, o Owner, pins baiduManagedReviewPins, raw, signature []byte) (baiduManagedReviewedUnit, error) {
	fail := func() (baiduManagedReviewedUnit, error) {
		return baiduManagedReviewedUnit{}, errBaiduManagedOptInRefused
	}
	if pins.Signer == ([ed25519.PublicKeySize]byte{}) || !validID(pins.InstallID) || pins.UID == 0 || pins.GID == 0 ||
		pins.UID != o.UID || pins.GID != o.GID || !baiduManagedDigestValid(pins.QualificationSHA) || !baiduManagedDigestValid(pins.ManagerSHA) ||
		len(raw) == 0 || len(raw) > 8192 || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(pins.Signer[:]), baiduManagedApprovalSigningBytes(raw), signature) {
		return fail()
	}
	var a baiduManagedApprovalV1
	if decodeClosed(raw, 8192, &a) != nil {
		return fail()
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(canonical, raw) || a.Format != baiduManagedApprovalFormat ||
		a.InstallID != pins.InstallID || a.UID != pins.UID || a.GID != pins.GID || a.ReleaseID != r.ID ||
		a.SourceCommit != r.Manifest.SourceCommit || a.SourceTree != r.Manifest.SourceTree ||
		a.ManifestSHA != r.ManifestSHA256 || a.ManagerSHA != pins.ManagerSHA || a.LauncherSHA != r.HelperSHA256 || a.ProductSHA != r.BinarySHA256 ||
		a.ReadOnlyQualification != baiduManagedQualification || a.QualificationSHA != pins.QualificationSHA ||
		!baiduManagedDigestValid(a.ProfileSHA) || !baiduManagedDigestValid(a.AppKeySHA) || a.ProfileSHA == a.AppKeySHA {
		return fail()
	}
	unit, err := renderBaiduManagedOptInUnit(r, o)
	if err != nil || a.UnitSHA != digest(unit) {
		return fail()
	}
	return baiduManagedReviewedUnit{unit, digest(raw), a}, nil
}

type baiduManagedProfileV1 struct {
	Version  int    `json:"version"`
	ClientID string `json:"clientId"`
	Folder   string `json:"folder"`
	Callback string `json:"callback"`
}

// Called only after both reviewed, held-FD byte reads. The profile has no
// path/pointer to the separate key, no stored grant and no upload/schedule
// fields. The same-device, read-only product constructor validates syntax
// without establishing a provider connection or starting a listener.
// Return only config, never the key.
func validateBaiduManagedInputs(review baiduManagedReviewedUnit, profile, key []byte) (baiduManagedProfileV1, error) {
	fail := func() (baiduManagedProfileV1, error) { return baiduManagedProfileV1{}, errBaiduManagedOptInRefused }
	if !baiduManagedDigestValid(review.policySHA) || review.approval.Format != baiduManagedApprovalFormat {
		return fail()
	}
	p, err := cloudstorage.DecodeBaiduManagedReadOnlyMaterial(profile, key, review.approval.ProfileSHA, review.approval.AppKeySHA)
	if err != nil {
		return fail()
	}
	return baiduManagedProfileV1{Version: 1, ClientID: p.ClientID, Folder: p.Folder, Callback: p.Callback}, nil
}
