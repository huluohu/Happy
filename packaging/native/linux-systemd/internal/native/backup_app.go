package native

import (
	"context"
	"errors"
	"path"
)

// AppBackupResult describes only the existing root-private application backup.
// It does not describe a user-media copy or authorize any restore.
type AppBackupResult struct {
	Operation     string `json:"operation"`
	Scope         string `json:"scope"`
	Status        string `json:"status"`
	Code          string `json:"code,omitempty"`
	BackupID      string `json:"backupID,omitempty"`
	ReceiptSHA256 string `json:"receiptSHA256,omitempty"`
}

const appBackupReceiptScope = "application-only-v1"

type appBackupEnvelope struct {
	Scope   string        `json:"scope"`
	Content BackupReceipt `json:"content"`
}

func decodeAppBackupEnvelope(raw []byte) (appBackupEnvelope, error) {
	var envelope appBackupEnvelope
	if err := decodeClosed(raw, 16<<10, &envelope); err != nil || envelope.Scope != appBackupReceiptScope {
		return envelope, errors.New("backup_scope_mismatch")
	}
	if err := validateBackupReceipt(envelope.Content); err != nil {
		return appBackupEnvelope{}, err
	}
	return envelope, nil
}

func (c *ownedCustody) readAppBackupEnvelope(id string) (appBackupEnvelope, []byte, error) {
	if !validID(id) {
		return appBackupEnvelope{}, nil, errors.New("invalid_backup_id")
	}
	if err := c.cold(); err != nil {
		return appBackupEnvelope{}, nil, err
	}
	raw, err := readBounded(c.fs, path.Join(c.paths.Control, "backups", id, "verified.json"), 16<<10)
	if err != nil {
		return appBackupEnvelope{}, nil, err
	}
	envelope, err := decodeAppBackupEnvelope(raw)
	return envelope, raw, err
}

func (c *ownedCustody) proveAppBackupScope() error {
	if err := c.cold(); err != nil {
		return err
	}
	pin, err := upgradeFolderCheckNeeded(c.fs, c.owner)
	if err != nil || pin != "" {
		return errors.New("external_media_absence_unverified")
	}
	return nil
}

// BackupApp never starts or stops a service. The caller must establish an
// already stopped, disabled owned installation before making this request.
func BackupApp(ctx context.Context, h ControllerHost) (out AppBackupResult, err error) {
	out = AppBackupResult{Operation: "backup-app", Scope: "application-only", Status: "refused", Code: "app_backup_established_custody_required"}
	defer func() {
		if errors.Is(err, ErrOutcomeUnknown) {
			out = AppBackupResult{Operation: "backup-app", Scope: "application-only", Status: "unknown", Code: "outcome_unknown"}
		}
	}()
	if h == nil {
		out.Code = "app_backup_custody_unsupported"
		return out, ErrUnavailable
	}
	c, s, r, _, _, err := openEstablished(ctx, h)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(c.Close())) }()
	lease, fresh, err := lockStopped(ctx, h, c)
	if err != nil {
		out.Code = "app_backup_stopped_custody_required"
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	if validateOwnedUnit(fresh.Unit) != nil || s.Unit.UnitFileState != "disabled" || fresh.Unit.UnitFileState != "disabled" ||
		fresh.BootID != s.BootID || fresh.Account.UID != r.Owner.UID || fresh.Account.GID != r.Owner.GID || fresh.Account.Name != r.Owner.Name {
		out.Code = "app_backup_stopped_disabled_required"
		return out, errors.New("app_backup_stopped_disabled_required")
	}
	owned, ok := c.(*ownedCustody)
	if !ok {
		out.Code = "app_backup_custody_unsupported"
		return out, ErrUnavailable
	}
	if err = owned.proveAppBackupScope(); err != nil {
		out.Code = "external_media_absence_unverified"
		return out, err
	}
	inv, err := c.InventoryData()
	if err != nil {
		return out, err
	}
	if err = owned.proveAppBackupScope(); err != nil {
		out.Code = "external_media_absence_unverified"
		return out, err
	}
	id, err := randomID()
	if err != nil {
		return out, err
	}
	out.Code = "app_backup_not_verified"
	receipt, err := owned.copyBackup(id, inv, true)
	if err != nil {
		if errors.Is(err, ErrChangesApplied) {
			out.Status = "partial"
		}
		return out, err
	}
	// A durable backup now exists even if the additional readback fails.
	out.Status = "partial"
	if receipt.ID != id {
		return out, changesApplied(errors.New("app_backup_receipt_mismatch"))
	}
	if err = owned.verifyBackup(receipt, inv, &r); err != nil {
		return out, changesApplied(err)
	}
	readback, raw, err := owned.readAppBackupEnvelope(id)
	if err != nil || readback.Content != receipt {
		return out, changesApplied(errors.New("app_backup_receipt_mismatch"))
	}
	out.Status, out.Code, out.BackupID, out.ReceiptSHA256 = "verified", "", id, digest(raw)
	return out, nil
}
