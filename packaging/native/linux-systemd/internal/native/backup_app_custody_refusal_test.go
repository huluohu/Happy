package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"testing"
)

type backupCustodyRefusalHost struct {
	*transitionHost
	mode string
}

func (h *backupCustodyRefusalHost) OpenOwned(ctx context.Context, p Paths, o Owner, purpose Purpose) (Custody, error) {
	if h.mode == "established" {
		return nil, errors.New("backend details are not public")
	}
	c, err := h.transitionHost.OpenOwned(ctx, p, o, purpose)
	if err != nil {
		return nil, err
	}
	return backupStateLockProbe{Custody: c, host: h}, nil
}

type backupStateLockProbe struct {
	Custody
	host *backupCustodyRefusalHost
}

func (c backupStateLockProbe) LockExistingState() (io.Closer, error) {
	switch c.host.mode {
	case "stopped lock":
		return nil, errors.New("backend details are not public")
	case "unknown":
		return nil, uncertainOutcome(errors.New("backend details are not public"))
	case "disabled drift":
		lease, err := c.Custody.LockExistingState()
		c.host.snap.Unit.UnitFileState = "enabled"
		return lease, err
	default:
		return c.Custody.LockExistingState()
	}
}

func TestBackupAppCustodyRefusalSeparatesEstablishedFromStoppedLock(t *testing.T) {
	for _, tc := range []struct {
		name, status, code string
	}{
		{"established", "refused", "app_backup_established_custody_required"},
		{"stopped lock", "refused", "app_backup_stopped_custody_required"},
		{"disabled drift", "refused", "app_backup_stopped_disabled_required"},
		{"unsupported", "refused", "app_backup_custody_unsupported"},
		{"unknown", "unknown", "outcome_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := transitionFixture(t)
			h.actions = nil
			got, err := BackupApp(context.Background(), &backupCustodyRefusalHost{h, tc.name})
			items, listErr := h.fs.Names(path.Join(ProductionPaths().Control, "backups"))
			if err == nil || got.Status != tc.status || got.Code != tc.code || got.BackupID != "" ||
				got.ReceiptSHA256 != "" || errors.Is(err, ErrOutcomeUnknown) != (tc.status == "unknown") ||
				len(h.actions) != 0 || len(items) != 0 || (listErr != nil && !os.IsNotExist(listErr)) {
				t.Fatalf("unclassified or unsafe backup refusal: %+v actions=%v", got, h.actions)
			}
		})
	}
}
