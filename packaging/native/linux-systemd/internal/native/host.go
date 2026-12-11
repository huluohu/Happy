package native

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
)

var ErrStateLockMissing = errors.New("state_lock_missing")

var ErrUnavailable = errors.New("native_operation_unavailable")

// OwnedReader has no mutation or lock operations. ReadOwned never repairs state.
type OwnedReader interface {
	ReadRecord(string) ([]byte, error)
	VerifyRelease(ReleaseIdentity) (Release, error)
	VerifyRemoval(ReleaseIdentity, string) (Release, bool, error)
	ReadUnit() ([]byte, error)
}

type Custody interface {
	OwnedReader
	VerifyBackup(BackupReceipt, TreeInventory) error
	WriteRecord(string, []byte) error
	Stage(*VerifiedBundle) (Release, error)
	LockExistingState() (io.Closer, error)
	VerifyUninitializedRemoval(Transaction) error
	InventoryData() (TreeInventory, error)
	Backup(string, TreeInventory) (BackupReceipt, error)
	InstallUnit([]byte) error
	EstablishInstallDurability(Release, string) error
	RemoveUnit(string) error
	RemoveRelease(Release, string) error
	ArchiveTerminal(Transaction) error
	Close() error
}
type ControllerHost interface {
	ReadOwned(context.Context, Paths, Owner) (OwnedReader, error)
	BeginInstall(context.Context, Paths, Owner, Transaction) (Custody, error)
	OpenInstallSettlement(context.Context, Paths, Owner, string) (Custody, error)
	Observe(context.Context) (HostSnapshot, error)
	OpenOwned(context.Context, Paths, Owner, Purpose) (Custody, error)
	Manager(context.Context, ManagerAction) (UnitSnapshot, error)
	InspectAsService(context.Context, Release, Owner) (Inspection, error)
	InspectUpgradeUserMediaAsService(context.Context, Release, Owner) (string, error)
	HealthAndOwnership(context.Context, Release, Owner) (ProcessHealth, error)
}

// Read-only service domain deliberately has no controller or private custody methods.
type ServiceReader interface {
	ReadActivation(context.Context) (Activation, error)
	Self(context.Context) (ServiceIdentity, error)
	VerifySelected(context.Context, Activation) (Release, error)
	InspectOwnData(context.Context, Release) (Inspection, error)
}

var errAccountSourceNotExclusivelyLocal = errors.New("account_source_not_exclusively_local")

func parseLocalAccount(owner Owner, passwd, group, nss []byte) (AccountObservation, error) {
	a := AccountObservation{Name: owner.Name, SupplementaryGroups: []uint32{}}
	foundNS := map[string]bool{}
	for _, line := range strings.Split(string(nss), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			parts[0] = strings.TrimSpace(parts[0])
		}
		if len(parts) == 2 && (parts[0] == "passwd" || parts[0] == "group" || parts[0] == "initgroups") {
			if foundNS[parts[0]] || strings.TrimSpace(parts[1]) != "files" {
				return a, errAccountSourceNotExclusivelyLocal
			}
			foundNS[parts[0]] = true
		}
	}
	if !foundNS["passwd"] || !foundNS["group"] {
		return a, errors.New("account_source_unverified")
	}
	names := 0
	uids := 0
	for _, line := range strings.Split(string(passwd), "\n") {
		if line == "" {
			continue
		}
		v := strings.Split(line, ":")
		if len(v) != 7 {
			return a, errors.New("passwd_invalid")
		}
		uid, e := strconv.ParseUint(v[2], 10, 32)
		if e != nil {
			return a, e
		}
		gid, e := strconv.ParseUint(v[3], 10, 32)
		if e != nil {
			return a, e
		}
		if uint32(gid) == owner.GID && v[0] != owner.Name {
			return a, errors.New("service_primary_group_shared")
		}
		if uint32(uid) == owner.UID {
			uids++
		}
		if v[0] == owner.Name {
			names++
			a.UID = uint32(uid)
			a.GID = uint32(gid)
			a.Local = true
			a.Persistent = true
			switch v[6] {
			case "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false":
				a.NonLogin = true
			}
		}
	}
	a.UniqueUID = uids == 1 && names == 1
	primary := 0
	for _, line := range strings.Split(string(group), "\n") {
		if line == "" {
			continue
		}
		v := strings.Split(line, ":")
		if len(v) != 4 {
			return a, errors.New("group_invalid")
		}
		gid, e := strconv.ParseUint(v[2], 10, 32)
		if e != nil {
			return a, e
		}
		if uint32(gid) == owner.GID {
			primary++
		}
		for _, member := range strings.Split(v[3], ",") {
			if uint32(gid) == owner.GID && member != "" && member != owner.Name {
				return a, errors.New("service_primary_group_shared")
			}
			if member == owner.Name && uint32(gid) != owner.GID {
				a.SupplementaryGroups = append(a.SupplementaryGroups, uint32(gid))
			}
		}
	}
	if primary != 1 {
		return a, errors.New("service_group_ambiguous")
	}
	return a, validateAccount(owner, a)
}

// This is only the credential contract; process execution belongs to Task 3.
type serviceCredentials struct {
	UID, GID uint32
	Groups   []uint32
}

func inspectionCredentials(owner Owner) (serviceCredentials, error) {
	if owner.UID == 0 || owner.GID == 0 || !accountName.MatchString(owner.Name) {
		return serviceCredentials{}, errors.New("nonroot_inspector_required")
	}
	return serviceCredentials{UID: owner.UID, GID: owner.GID, Groups: []uint32{}}, nil
}
