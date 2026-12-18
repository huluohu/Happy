package native

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path"
)

func decodeBaiduReviewBundle(raw []byte, bundleSHA, signerSHA string) (baiduReviewBundle, baiduSelectedRootPinsV1, error) {
	var wire baiduReviewBundleWire
	var pins baiduSelectedRootPinsV1
	refuse := func() (baiduReviewBundle, baiduSelectedRootPinsV1, error) {
		return baiduReviewBundle{}, baiduSelectedRootPinsV1{}, errBaiduManagedOptInRefused
	}
	if len(raw) == 0 || len(raw) > BaiduReviewBundleMax || bundleSHA != digest(raw) || !baiduManagedDigestValid(signerSHA) ||
		decodeClosed(raw, BaiduReviewBundleMax, &wire) != nil || wire.Format != baiduReviewBundleFormat {
		return refuse()
	}
	decode := base64.StdEncoding.Strict().DecodeString
	pinsBytes, pe := decode(wire.Pins)
	approval, ae := decode(wire.Approval)
	signature, se := decode(wire.Signature)
	bundle := baiduReviewBundle{pinsBytes, approval, signature}
	if pe != nil || ae != nil || se != nil || len(pinsBytes) == 0 || len(pinsBytes) > 512 ||
		len(approval) == 0 || len(approval) > 8192 || len(signature) != ed25519.SignatureSize {
		return refuse()
	}
	canonical, e := encodeBaiduReviewBundle(bundle)
	if e != nil || !bytes.Equal(canonical, raw) || decodeClosed(bundle.Pins, 512, &pins) != nil || pins.Format != "happy-native-baidu-root-pins-v1" {
		return refuse()
	}
	key, e := hex.DecodeString(pins.Signer)
	if e != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != pins.Signer || digest(key) != signerSHA {
		return refuse()
	}
	return bundle, pins, nil
}

// Publish only after checking every existing file. A retry can fill only
// omissions in this exact reviewed set; it never overwrites a different pin.
func publishBaiduReviewFiles(c *ownedCustody, reviewed baiduReviewBundle, recheck func() error) (written bool, err error) {
	parts := []struct {
		name string
		raw  []byte
	}{{baiduSelectedReviewPins, reviewed.Pins}, {baiduSelectedReview, reviewed.Approval}, {baiduSelectedSignature, reviewed.Signature}}
	var missing [3]bool
	for i, item := range parts {
		_, err := c.fs.Stat(path.Join(c.paths.Control, item.name))
		if errors.Is(err, os.ErrNotExist) {
			missing[i] = true
			continue
		}
		if err != nil {
			return false, err
		}
		got, _, err := readBaiduSelectedProof(c, item.name, int64(len(item.raw)))
		if err != nil || !bytes.Equal(got, item.raw) {
			return false, errBaiduManagedOptInRefused
		}
	}
	if err := recheck(); err != nil {
		return false, err
	}
	defer func() {
		if written && err != nil {
			err = changesApplied(err)
		}
	}()
	for i, item := range parts {
		if !missing[i] {
			continue
		}
		if err := atomicBytes(c.fs, path.Join(c.paths.Control, item.name), item.raw, 0600, false); err != nil {
			if errors.Is(err, ErrChangesApplied) {
				err = uncertainOutcome(err)
			}
			return written, err
		}
		written = true
	}
	for _, item := range parts {
		if err := establishPrivateDurability(c.fs, path.Join(c.paths.Control, item.name), item.raw); err != nil {
			return written, uncertainOutcome(err)
		}
	}
	return written, nil
}

// ProvisionBaiduManagedApproval installs nothing except an exact externally
// approved proof for the current stopped native service. In particular it
// has no publisher private key and never starts or selects a unit.
func ProvisionBaiduManagedApproval(ctx context.Context, host ControllerHost, raw []byte, bundleSHA, signerSHA string) (out Outcome, err error) {
	out = outcome("provision-baidu-readonly", "refused", "")
	defer func() { classifyUnknownOutcome(&out, err) }()
	bundle, pins, err := decodeBaiduReviewBundle(raw, bundleSHA, signerSHA)
	if err != nil {
		return out, err
	}
	err = withStoppedBaiduReview(ctx, host, pins.ManagerSHA, func(c *ownedCustody, r Release, receipt InstallationReceipt, recheck func() error) error {
		bound, err := bindBaiduInstalledOptIn(r, receipt, bundle.Pins, bundle.Approval, bundle.Signature)
		if err != nil {
			return err
		}
		if err := c.checkBaiduSelectionMaterials(bound); err != nil {
			return err
		}
		written, err := publishBaiduReviewFiles(c, bundle, recheck)
		if err != nil {
			return err
		}
		out.Status = "review_already_provisioned"
		if written {
			out.Status = "review_provisioned_stopped"
		}
		return nil
	})
	return out, err
}
