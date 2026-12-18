package native

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const (
	baiduSyntheticManagedProfile = `{"version":1,"clientId":"ownedTest","folder":"/approved","callback":"http://127.0.0.1:39589/baidu/callback"}`
	baiduSyntheticManagedKey     = "owned-synthetic-key\n"
)

func baiduOwnedOptInFixture(t *testing.T) (Release, Owner, baiduManagedReviewPins, baiduManagedApprovalV1, ed25519.PrivateKey) {
	t.Helper()
	r, _ := httpsProfileFixture()
	o := goodOwner()
	candidate, err := renderBaiduManagedOptInUnit(r, o)
	if err != nil {
		t.Fatal(err)
	}
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	var pk [ed25519.PublicKeySize]byte
	copy(pk[:], sk.Public().(ed25519.PublicKey))
	p := baiduManagedReviewPins{Signer: pk, InstallID: "fixture-no-stock-authority", UID: o.UID, GID: o.GID,
		QualificationSHA: digest([]byte("synthetic fixture qualification")), ManagerSHA: digest([]byte("owned manager identity claim"))}
	a := baiduManagedApprovalV1{Format: baiduManagedApprovalFormat, InstallID: p.InstallID, UID: o.UID, GID: o.GID,
		ReleaseID: r.ID, SourceCommit: r.Manifest.SourceCommit, SourceTree: r.Manifest.SourceTree, ManifestSHA: r.ManifestSHA256,
		ManagerSHA: p.ManagerSHA, LauncherSHA: r.HelperSHA256, ProductSHA: r.BinarySHA256, UnitSHA: digest(candidate),
		ProfileSHA: digest([]byte(baiduSyntheticManagedProfile)), AppKeySHA: digest([]byte(baiduSyntheticManagedKey)),
		ReadOnlyQualification: baiduManagedQualification, QualificationSHA: p.QualificationSHA}
	return r, o, p, a, sk
}

func baiduSignOptIn(t *testing.T, a baiduManagedApprovalV1, sk ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(sk, baiduManagedApprovalSigningBytes(raw))
}

func TestBaiduManagedOptInUnitDoesNotChangeOrdinaryRenderedUnit(t *testing.T) {
	r, o, p, a, sk := baiduOwnedOptInFixture(t)
	before, err := RenderUnit(r, o)
	if err != nil {
		t.Fatal(err)
	}
	raw, sig := baiduSignOptIn(t, a, sk)
	review, err := verifyBaiduManagedOptIn(r, o, p, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	after, err := RenderUnit(r, o)
	if err != nil || !bytes.Equal(before, after) || bytes.Equal(after, review.unit) || strings.Contains(string(after), "Credential=") {
		t.Fatal("ordinary renderer changed")
	}
	want := []string{
		"\nExecStartPre=" + r.Directory + "/happy-native baidu-managed-service-check\n",
		"\nLoadCredential=baidu-profile:/etc/happy/credentials/baidu/profile.json\n",
		"\nLoadCredential=baidu-app-key:/etc/happy/credentials/baidu/app-key\n",
		"\nExecStart=" + r.Directory + "/happy baidu-managed-start\n",
	}
	for _, need := range want {
		if !strings.Contains(string(review.unit), need) {
			t.Fatal("missing fixed stanza")
		}
	}
	for _, reject := range []string{"[Install]", "WantedBy=", "Environment=", "SetCredential", "ImportCredential", "CREDENTIALS_DIRECTORY", baiduSyntheticManagedKey} {
		if strings.Contains(string(review.unit), reject) {
			t.Fatal("non-approved unit contents")
		}
	}
	if strings.Count(string(review.unit), "LoadCredential=") != 2 || review.policySHA != digest(raw) {
		t.Fatal("approval mismatch")
	}
	legacy, _ := restartProfileFixture()
	if _, err := renderBaiduManagedOptInUnit(legacy, o); !errors.Is(err, errBaiduManagedOptInRefused) {
		t.Fatal("non-HTTPS release got a managed unit")
	}
}

func TestBaiduManagedOptInRefusesReplacementMandatoryPins(t *testing.T) {
	r, o, p, a, sk := baiduOwnedOptInFixture(t)
	raw, sig := baiduSignOptIn(t, a, sk)
	for name, mutate := range map[string]func(*baiduManagedApprovalV1){
		"install":           func(v *baiduManagedApprovalV1) { v.InstallID = "other" },
		"owner":             func(v *baiduManagedApprovalV1) { v.UID++ },
		"source":            func(v *baiduManagedApprovalV1) { v.SourceTree = strings.Repeat("c", 40) },
		"unit":              func(v *baiduManagedApprovalV1) { v.UnitSHA = strings.Repeat("d", 64) },
		"launcher":          func(v *baiduManagedApprovalV1) { v.LauncherSHA = strings.Repeat("d", 64) },
		"manager":           func(v *baiduManagedApprovalV1) { v.ManagerSHA = strings.Repeat("d", 64) },
		"product":           func(v *baiduManagedApprovalV1) { v.ProductSHA = strings.Repeat("d", 64) },
		"authorization":     func(v *baiduManagedApprovalV1) { v.QualificationSHA = strings.Repeat("e", 64) },
		"no approved path":  func(v *baiduManagedApprovalV1) { v.ReadOnlyQualification = "ordinary-https" },
		"same input digest": func(v *baiduManagedApprovalV1) { v.AppKeySHA = v.ProfileSHA },
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			mutate(&b)
			fresh, signed := baiduSignOptIn(t, b, sk)
			if _, err := verifyBaiduManagedOptIn(r, o, p, fresh, signed); err == nil {
				t.Fatal("signed replacement admitted without original pins")
			}
		})
	}
	wrong := p
	wrong.Signer = ([ed25519.PublicKeySize]byte{})
	if _, err := verifyBaiduManagedOptIn(r, o, wrong, raw, sig); err == nil {
		t.Fatal("untrusted issuer")
	}
	for _, repack := range [][]byte{append(bytes.Clone(raw), '\n'), []byte(strings.Replace(string(raw), `"uid":`, `"uid":0,"uid":`, 1))} {
		if _, err := verifyBaiduManagedOptIn(r, o, p, repack, ed25519.Sign(sk, baiduManagedApprovalSigningBytes(repack))); err == nil {
			t.Fatal("noncanonical approval admitted")
		}
	}
}

func TestBaiduManagedOptInOnlyExactTwoReviewedInputs(t *testing.T) {
	r, o, p, a, sk := baiduOwnedOptInFixture(t)
	validProfile, key := []byte(baiduSyntheticManagedProfile), []byte(baiduSyntheticManagedKey)
	verify := func(t *testing.T, a baiduManagedApprovalV1) baiduManagedReviewedUnit {
		t.Helper()
		raw, sig := baiduSignOptIn(t, a, sk)
		v, err := verifyBaiduManagedOptIn(r, o, p, raw, sig)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := verify(t, a)
	seen, err := validateBaiduManagedInputs(v, validProfile, key)
	if err != nil || seen.Folder != "/approved" {
		t.Fatal("exact owned profiles rejected", err)
	}
	if _, err = validateBaiduManagedInputs(v, validProfile, append(bytes.Clone(key), 'a')); err == nil {
		t.Fatal("substitute key admitted")
	}
	if _, err = validateBaiduManagedInputs(v, append(bytes.Clone(validProfile), ' '), key); err == nil {
		t.Fatal("substitute profile admitted")
	}
	for _, field := range []string{`"clientSecretFile":"/other"`, `"uploadJournalDirectory":"/foreign"`, `"accessToken":"fixture"`, `"mode":"write"`, `"schedule":true`, `"version":2`} {
		extra := []byte(strings.TrimSuffix(string(validProfile), "}") + "," + field + "}")
		mod := a
		mod.ProfileSHA = digest(extra)
		if _, err = validateBaiduManagedInputs(verify(t, mod), extra, key); err == nil {
			t.Fatal("invalid independently signed profile accepted")
		}
	}
	for _, replacement := range []string{"http://127.0.0.1:39589/baidu/callback", "/approved"} {
		extra := []byte(strings.Replace(string(validProfile), replacement, "https://external.invalid/elsewhere", 1))
		mod := a
		mod.ProfileSHA = digest(extra)
		if _, err = validateBaiduManagedInputs(verify(t, mod), extra, key); err == nil {
			t.Fatal("invalid approved browser target accepted")
		}
	}
}
