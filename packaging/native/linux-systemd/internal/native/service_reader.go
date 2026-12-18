package native

import (
	"context"
	"encoding/json"
	"errors"
)

// This entrypoint cannot acquire controller custody or perform manager actions:
// its closed ServiceReader dependency exposes only public/self read operations.
func ServiceCheck(ctx context.Context, reader ServiceReader) error {
	return serviceCheck(ctx, reader, RenderUnit, false)
}

// ServiceCheckBaiduManaged checks only authority to launch the admitted
// executable. ExecStartPre must not read or authorize the credential inodes:
// systemd prepares the credential directory again for the main command.
func ServiceCheckBaiduManaged(ctx context.Context, reader ServiceReader) error {
	return serviceCheck(ctx, reader, renderBaiduManagedOptInUnit, true)
}

func serviceCheck(ctx context.Context, reader ServiceReader, render func(Release, Owner) ([]byte, error), requireFresh bool) error {
	a, e := reader.ReadActivation(ctx)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(a)
	if e != nil {
		return e
	}
	if e = validateRecord("activation.json", raw); e != nil {
		return e
	}
	self, e := reader.Self(ctx)
	if e != nil {
		return e
	}
	if self.EUID == 0 || self.EGID == 0 || self.EUID != a.UID || self.EGID != a.GID || self.Executable.ExeInode == 0 || self.Executable.ExeSHA256 != a.HelperSHA256 {
		return errors.New("service_identity_mismatch")
	}
	// The primary GID may appear in getgroups(2); it confers no additional group.
	for _, g := range self.SupplementaryGroups {
		if g != self.EGID {
			return errors.New("service_extra_group")
		}
	}
	switch a.State {
	case "ready":
		if requireFresh {
			return errors.New("activation_not_authorized")
		}
	case "start-authorized":
		if a.BootID == "" || a.BootID != self.BootID {
			return errors.New("activation_boot_mismatch")
		}
	default:
		return errors.New("activation_not_authorized")
	}
	r, e := reader.VerifySelected(ctx, a)
	if e != nil {
		return e
	}
	if e = validateRelease(r); e != nil {
		return e
	}
	if r.ID != a.ReleaseID || r.BinarySHA256 != a.BinarySHA256 || r.HelperSHA256 != a.HelperSHA256 || r.ManifestSHA256 != a.ManifestSHA256 {
		return errors.New("activation_release_mismatch")
	}
	unit, e := render(r, Owner{UID: a.UID, GID: a.GID})
	if e != nil {
		return e
	}
	if digest(unit) != a.UnitSHA256 {
		return errors.New("activation_unit_mismatch")
	}
	inspection, e := reader.InspectOwnData(ctx, r)
	if e != nil {
		return e
	}
	if e = AdmitReleaseInspection(r, inspection, RestartAdmission); e != nil {
		return e
	}
	// A maintenance gate changed during inspection must never be admitted.
	latest, e := reader.ReadActivation(ctx)
	if e != nil {
		return e
	}
	if latest != a {
		return errors.New("activation_changed")
	}
	return nil
}
