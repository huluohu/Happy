package native

import (
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestBaiduSelectedStartRootApprovalBindsInstalledUnitAndAttempt(t *testing.T) {
	r, owner, p, a, signer := baiduOwnedOptInFixture(t)
	raw, sig := baiduSignOptIn(t, a, signer)
	pins, err := json.Marshal(baiduSelectedRootPinsV1{
		Format: "happy-native-baidu-root-pins-v1", Signer: hex.EncodeToString(p.Signer[:]),
		ManagerSHA: p.ManagerSHA, QualificationSHA: p.QualificationSHA,
	})
	if err != nil {
		t.Fatal(err)
	}
	unit, err := renderBaiduManagedOptInUnit(r, owner)
	if err != nil {
		t.Fatal(err)
	}
	receipt := InstallationReceipt{InstallID: p.InstallID, Owner: owner, Release: releaseIdentity(r), UnitSHA256: digest(unit)}
	_, tx, _ := baiduRootReceiptFixture()
	tx.Owner, tx.NewRelease, tx.SelectedRelease, tx.NewUnitSHA256 = owner, receipt.Release, receipt.Release, receipt.UnitSHA256
	activation := activationFor(tx, receipt.InstallID, "fixture-boot", "start-authorized")
	check := func(receipt InstallationReceipt, a Activation, tx Transaction, unit, pins, sig []byte) (baiduRootStartupApproval, error) {
		return bindBaiduSelectedStartApproval(r, a, tx, receipt, unit, pins, raw, sig)
	}
	got, err := check(receipt, activation, tx, unit, pins, sig)
	if err != nil || got.InstallID != receipt.InstallID || got.TransactionID != tx.ID || got.BootID != activation.BootID ||
		got.PolicySHA != digest(raw) || got.ManagerSHA != a.ManagerSHA || got.ProfileSHA != a.ProfileSHA || got.KeySHA != a.AppKeySHA {
		t.Fatal("exact reviewed installation and start attempt refused")
	}
	bad := func(name string, receipt InstallationReceipt, a Activation, tx Transaction, unit, pins, sig []byte) {
		t.Run(name, func(t *testing.T) {
			got, err := check(receipt, a, tx, unit, pins, sig)
			if err == nil || got != (baiduRootStartupApproval{}) {
				t.Fatal("different proof obtained the selected start binding")
			}
		})
	}
	otherReceipt := receipt
	otherReceipt.InstallID = "other-owned-test-install"
	bad("different install", otherReceipt, activation, tx, unit, pins, sig)
	wrongUnit, err := RenderUnit(r, owner)
	if err != nil {
		t.Fatal(err)
	}
	bad("ordinary unit", receipt, activation, tx, wrongUnit, pins, sig)
	bad("no independently provisioned root pin", receipt, activation, tx, unit, nil, sig)
	bad("no release review signature", receipt, activation, tx, unit, pins, nil)
	oldActivation := activation
	oldActivation.TransactionID = "other-attempt"
	bad("activation from another transaction", receipt, oldActivation, tx, unit, pins, sig)
	boot := tx
	boot.DesiredBoot = true
	bad("ordinary boot allowance is not Baidu startup", receipt, activation, boot, unit, pins, sig)
}
