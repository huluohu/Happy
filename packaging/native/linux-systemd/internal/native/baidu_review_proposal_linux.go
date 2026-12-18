package native

import (
	"context"
	"errors"
	"os"
)

// withStoppedBaiduReview grants no operation by itself. It keeps both existing
// custody locks held while a review command reads or installs proof material.
func withStoppedBaiduReview(ctx context.Context, host ControllerHost, manager string,
	use func(*ownedCustody, Release, InstallationReceipt, func() error) error) (err error) {
	h, ok := host.(*linuxHost)
	if !ok || os.Geteuid() != 0 || ctx == nil || ctx.Err() != nil || !baiduManagedDigestValid(manager) {
		return errBaiduManagedOptInRefused
	}
	any, initial, receipt, a, r, err := openEstablishedWith(ctx, h, validateOwnedUnit, verifySelectedUnit)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(any.Close())) }()
	c, ok := any.(*ownedCustody)
	if !ok || initial.Unit.UnitFileState != "disabled" || a.UnitSHA256 != receipt.UnitSHA256 ||
		validateStoppedObservation(initial) != nil || c.guard() != nil {
		return errBaiduManagedOptInRefused
	}
	lease, stopped, err := lockStopped(ctx, h, c)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	current := func(s HostSnapshot) bool {
		return s.BootID == initial.BootID && s.BootID != "" && s.Unit.UnitFileState == "disabled" &&
			validateStoppedObservation(s) == nil && validateOwnedUnit(s.Unit) == nil &&
			validateAccount(receipt.Owner, s.Account) == nil && ctx.Err() == nil && c.guard() == nil
	}
	if !current(stopped) || checkBaiduSelectionManager(ctx, manager, stopped.BootID) != nil {
		return errBaiduManagedOptInRefused
	}
	recheck := func() error {
		after, e := h.Observe(ctx)
		if e != nil || !current(after) || verifySelectedUnit(c, r, receipt.Owner, receipt.UnitSHA256) != nil {
			return errBaiduManagedOptInRefused
		}
		return nil
	}
	return use(c, r, receipt, recheck)
}

// ReviewBaiduManagedApproval reads a stopped installation and its fixed
// credential inputs. No receipt, unit, boot link, signature or pin is written.
func ReviewBaiduManagedApproval(ctx context.Context, host ControllerHost, manager, qualification string) ([]byte, error) {
	if !baiduManagedDigestValid(qualification) {
		return nil, errBaiduManagedOptInRefused
	}
	var proposal []byte
	err := withStoppedBaiduReview(ctx, host, manager, func(c *ownedCustody, r Release, receipt InstallationReceipt, recheck func() error) error {
		profile, key, err := c.readBaiduSelectionMaterials()
		if err != nil {
			return err
		}
		defer clear(profile)
		defer clear(key)
		proposal, err = buildBaiduReviewProposal(r, receipt, manager, qualification, profile, key)
		if err != nil {
			return err
		}
		return recheck()
	})
	if err != nil {
		return nil, err
	}
	return proposal, nil
}
