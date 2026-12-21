package native

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

const ownershipLimit = 16 << 10
const transactionLimit = 64 << 10

var accountName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validateAccount(o Owner, a AccountObservation) error {
	if !accountName.MatchString(o.Name) || o.UID == 0 || o.GID == 0 || a.Name != o.Name || a.UID != o.UID || a.GID != o.GID || !a.Local || !a.Persistent || !a.NonLogin || !a.UniqueUID || len(a.SupplementaryGroups) != 0 {
		return errors.New("service_account_untrusted")
	}
	return nil
}
func validateObject(o ObjectIdentity, uid, gid, mode uint32, kind string, dev uint64, acl bool) error {
	if o.Kind != kind || o.UID != uid || o.GID != gid || o.Mode != mode || o.Device != dev || acl || o.Inode == 0 || o.Size < 0 || (kind == "file" && o.Links != 1) {
		return errors.New("custody_object_untrusted")
	}
	return nil
}
func validateAdoption(p Purpose, recorded bool, exists []bool) error {
	switch p {
	case NewInstall:
		if recorded {
			return errors.New("installation_already_owned")
		}
		for _, v := range exists {
			if v {
				return errors.New("preexisting_path_unowned")
			}
		}
	case ExistingInstall, RetainedReuse:
		if !recorded {
			return errors.New("ownership_record_required")
		}
	default:
		return errors.New("invalid_custody_purpose")
	}
	return nil
}
func validateExistingLock(o ObjectIdentity, owner Owner, dev uint64) error {
	return validateObject(o, owner.UID, owner.GID, 0600, "file", dev, false)
}

type ResourceClaim struct {
	Path     string         `json:"path"`
	Intent   bool           `json:"intent"`
	Observed bool           `json:"observed"`
	Identity ObjectIdentity `json:"identity"`
}
type OwnershipRecord struct {
	Format    string          `json:"format"`
	InstallID string          `json:"installID"`
	Owner     Owner           `json:"owner"`
	Paths     Paths           `json:"paths"`
	Resources []ResourceClaim `json:"resources"`
}
type InstallationReceipt struct {
	Format       string          `json:"format"`
	InstallID    string          `json:"installID"`
	Owner        Owner           `json:"owner"`
	Release      ReleaseIdentity `json:"release"`
	UnitSHA256   string          `json:"unitSHA256"`
	RetainedData bool            `json:"retainedData"`
}

// fsAccess is private. Only the Linux backend is linked into production; the
// owned-temp implementation exists exclusively in _test.go.
type fsAccess interface {
	Open(string) (*os.File, ObjectIdentity, error)
	Stat(string) (ObjectIdentity, error)
	Create(string, uint32) (*os.File, error)
	Write(*os.File, []byte) (int, error)
	Mkdir(string, uint32, Owner) error
	Names(string) ([]string, error)
	Rename(string, string, bool) error
	Remove(string, bool) error
	SyncFile(*os.File) error
	SyncDir(string) error
	Available(string) (uint64, error)
	Lock(*os.File) (io.Closer, error)
	Anchor(string, ObjectIdentity)
	Check() error
}
type ownedCustody struct {
	fs             fsAccess
	paths          Paths
	owner          Owner
	ownership      OwnershipRecord
	operation      io.Closer
	state          *stateLease
	closed         bool
	observe        func() (HostSnapshot, error)
	candidateBytes int64
}
type stateLease struct {
	lock     io.Closer
	file     *os.File
	custody  *ownedCustody
	identity ObjectIdentity
	closed   bool
}

func (s *stateLease) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	e := s.lock.Close()
	ce := s.file.Close()
	if s.custody.state == s {
		s.custody.state = nil
	}
	return errors.Join(e, ce)
}
func (c *ownedCustody) guard() error {
	if c.closed || c.operation == nil {
		return errors.New("operation_lock_required")
	}
	return c.fs.Check()
}
func (c *ownedCustody) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	var e error
	if c.state != nil {
		e = c.state.Close()
	}
	if c.operation != nil {
		e = errors.Join(e, c.operation.Close())
		c.operation = nil
	}
	return e
}
func randomID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(b[:]), nil
}
func recordSpec(name string) (int64, any, error) {
	switch name {
	case "ownership.json":
		return ownershipLimit, &OwnershipRecord{}, nil
	case "receipt.json":
		return transactionLimit, &InstallationReceipt{}, nil
	case "transaction.json":
		return transactionLimit, &Transaction{}, nil
	case "activation.json":
		return 16 << 10, &Activation{}, nil
	}
	if isRetainedName(name) {
		return retainedLimit, &RetainedRecord{}, nil
	}
	if isForwardCutoverIntentName(name) {
		return transactionLimit, &forwardCutoverIntent{}, nil
	}
	if isRemovalIntentName(name) {
		return removalIntentLimit, &ReleaseRemovalIntent{}, nil
	}
	parts := strings.Split(name, "/")
	if len(parts) == 2 && parts[0] == "transactions" && strings.HasSuffix(parts[1], ".json") && validID(strings.TrimSuffix(parts[1], ".json")) {
		return transactionLimit, &Transaction{}, nil
	}
	if len(parts) == 3 && parts[0] == "backups" && validID(parts[1]) && parts[2] == "verified.json" {
		return 16 << 10, &BackupReceipt{}, nil
	}
	return 0, nil, errors.New("record_name_not_allowed")
}
func validateRecord(name string, raw []byte) error {
	limit, out, e := recordSpec(name)
	if e != nil {
		return e
	}
	if e = decodeClosed(raw, limit, out); e != nil {
		return e
	}
	switch v := out.(type) {
	case *forwardCutoverIntent:
		if e := v.validate(); e != nil {
			return e
		}
		if name != forwardCutoverIntentName(v.Stage.TransactionID) {
			return errors.New("forward_recovery_intent_name_mismatch")
		}
	case *RetainedRecord:
		if e := validateRetained(*v); e != nil {
			return e
		}
		if name != retainedName(v.RemovalTransactionID) {
			return errors.New("retained_record_name_mismatch")
		}
	case *ReleaseRemovalIntent:
		if _, e := validateRemovalIntent(*v); e != nil {
			return e
		}
		if name != removalIntentName(v.TransactionID, v.Release.ManifestSHA256) {
			return errors.New("removal_record_name_mismatch")
		}
	case *OwnershipRecord:
		if v.Format != "happy-ownership-v1" || !validID(v.InstallID) || v.Paths != ProductionPaths() || len(v.Resources) > 16 || v.Owner.UID == 0 || v.Owner.GID == 0 {
			return errors.New("invalid_ownership_record")
		}
		seen := map[string]bool{}
		for _, r := range v.Resources {
			if seen[r.Path] || !r.Intent || r.Path == "" {
				return errors.New("invalid_resource_claim")
			}
			seen[r.Path] = true
		}
	case *InstallationReceipt:
		if v.Format != "happy-installation-v1" || !validID(v.InstallID) || v.Owner.UID == 0 || v.Owner.GID == 0 || !hashPattern.MatchString(v.UnitSHA256) {
			return errors.New("invalid_installation_receipt")
		}
	case *BackupReceipt:
		if e := validateBackupReceipt(*v); e != nil {
			return e
		}
		// Only the exact managed rollback receipt belongs under this
		// transaction's deterministic name; caller-chosen copies cannot
		// become a different transaction's verified backup identity.
		if name != path.Join("backups", v.ID, "verified.json") {
			return errors.New("backup_receipt_name_mismatch")
		}
	case *Transaction:
		if !oneOf(v.TerminalStatus, "", "installed_initialization_required", "running_management_ready", "stopped_same_release", "installed_stopped", "aborted_before_candidate", "removed_data_retained", forwardRecoveryHandedOff) {
			return errors.New("invalid_transaction_terminal_status")
		}
		if v.TerminalStatus == forwardRecoveryHandedOff && (v.Operation != "upgrade" || v.Phase != "completed" ||
			!v.CandidateMayHaveRun || v.SelectedRelease != v.NewRelease || v.OldRelease == v.NewRelease ||
			v.GateState != "blocked" || v.DesiredBoot || v.DesiredRunning) {
			return errors.New("invalid_forward_recovery_history")
		}
		if e := validateUninitializedShape(*v); e != nil {
			return e
		}
		if e := validateReuseShape(*v); e != nil {
			return e
		}
		if v.Format != "happy-transaction-v1" || !validID(v.ID) || len(v.Attempts) > 16 {
			return errors.New("invalid_transaction")
		}
		for _, a := range v.Attempts {
			if !validID(a.ID) || !validSettlement(a.Action) {
				return errors.New("invalid_attempt")
			}
		}
	case *Activation:
		if v.Format != "happy-activation-v1" || !validID(v.InstallID) || !validID(v.ReleaseID) || !validID(v.TransactionID) || v.UID == 0 || v.GID == 0 {
			return errors.New("invalid_activation")
		}
		for _, h := range []string{v.BinarySHA256, v.HelperSHA256, v.ManifestSHA256, v.UnitSHA256} {
			if !hashPattern.MatchString(h) {
				return errors.New("invalid_activation_digest")
			}
		}
		switch v.State {
		case "blocked", "selected":
		case "start-authorized":
			if v.BootID == "" || !v.CandidateMayHaveRun {
				return errors.New("invalid_activation_authorization")
			}
		case "ready":
			if !v.CandidateMayHaveRun {
				return errors.New("invalid_activation_authorization")
			}
		default:
			return errors.New("invalid_activation_state")
		}
	}
	return nil
}
func validSettlement(a SettlementAction) bool {
	switch a {
	case FinishInstall, FinishUninstall, RestoreOldSelection, RestoreVerifiedApplication, CompleteReady, StopSelected, StartSelected, LeaveStopped:
		return true
	}
	return false
}
func readBounded(fs fsAccess, name string, limit int64) ([]byte, error) {
	f, s, e := fs.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if s.Kind != "file" || s.Links != 1 || s.Size > limit {
		return nil, errors.New("record_size_or_type")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("record_read_failed")
	}
	after, e := fs.Stat(name)
	if e != nil || s != after {
		return nil, errors.New("record_changed")
	}
	return b, nil
}
func (c *ownedCustody) ReadRecord(name string) ([]byte, error) {
	if e := c.guard(); e != nil {
		return nil, e
	}
	limit, _, e := recordSpec(name)
	if e != nil {
		return nil, e
	}
	target := path.Join(c.paths.Control, name)
	if name == "activation.json" {
		target = c.paths.Activation
	}
	b, e := readBounded(c.fs, target, limit)
	if e != nil {
		return nil, e
	}
	if e = validateRecord(name, b); e != nil {
		return nil, e
	}
	return b, nil
}
func atomicBytes(fs fsAccess, target string, raw []byte, mode uint32, replace bool) (err error) {
	id, e := randomID()
	if e != nil {
		return e
	}
	tmp := path.Join(path.Dir(target), ".pending-"+id)
	f, e := fs.Create(tmp, mode)
	if e != nil {
		return e
	}
	// Even an unpublished pending file is a confirmed change, not settlement authority.
	defer func() { err = changesApplied(err) }()
	_, we := io.Copy(f, bytes.NewReader(raw))
	se := fs.SyncFile(f)
	ce := f.Close()
	if e = errors.Join(we, se, ce); e != nil {
		return e
	}
	if e = fs.Rename(tmp, target, replace); e != nil {
		return e
	}
	if e = fs.SyncDir(path.Dir(target)); e != nil {
		return fmt.Errorf("durability_uncertain: %w", e)
	}
	return nil
}
func (c *ownedCustody) WriteRecord(name string, raw []byte) error {
	if e := c.guard(); e != nil {
		return e
	}
	if isRetainedName(name) {
		return c.publishRetained(name, raw)
	}
	if strings.Contains(name, "/") {
		return errors.New("history_is_append_only")
	}
	if isRemovalIntentName(name) {
		return errors.New("removal_intent_immutable")
	}
	if name == "ownership.json" {
		return errors.New("ownership_provenance_immutable")
	}
	if e := validateRecord(name, raw); e != nil {
		return e
	}
	// Private authorization MUST already be durable before a public executable gate.
	if name == "activation.json" {
		var a Activation
		_ = decodeClosed(raw, 16<<10, &a)
		if a.InstallID != c.ownership.InstallID || a.UID != c.owner.UID || a.GID != c.owner.GID {
			return errors.New("activation_owner_mismatch")
		}
		if a.State == "start-authorized" || a.State == "ready" {
			b, e := c.ReadRecord("transaction.json")
			if e != nil {
				return e
			}
			var tx Transaction
			if e = decodeClosed(b, transactionLimit, &tx); e != nil {
				return e
			}
			unitSHA := ""
			if tx.SelectedRelease == tx.NewRelease {
				unitSHA = tx.NewUnitSHA256
			} else if tx.SelectedRelease == tx.OldRelease {
				unitSHA = tx.OldUnitSHA256
			}
			if !tx.CandidateMayHaveRun || tx.Owner != c.owner || unitSHA != a.UnitSHA256 || tx.ID != a.TransactionID || tx.SelectedRelease.ID != a.ReleaseID || tx.SelectedRelease.BinarySHA256 != a.BinarySHA256 || tx.SelectedRelease.HelperSHA256 != a.HelperSHA256 || tx.SelectedRelease.ManifestSHA256 != a.ManifestSHA256 {
				return errors.New("private_authorization_required")
			}
			if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, "transaction.json"), b); e != nil {
				return e
			}
		}
		return atomicBytes(c.fs, c.paths.Activation, raw, 0644, true)
	}
	if name == "receipt.json" {
		var r InstallationReceipt
		if e := decodeClosed(raw, transactionLimit, &r); e != nil {
			return e
		}
		if r.InstallID != c.ownership.InstallID || r.Owner != c.owner {
			return errors.New("receipt_owner_mismatch")
		}
	}

	if name == "transaction.json" {
		var next Transaction
		_ = decodeClosed(raw, transactionLimit, &next)
		old, e := c.ReadRecord(name)
		if e == nil {
			var prev Transaction
			_ = decodeClosed(old, transactionLimit, &prev)
			if reuseInstall(prev) != reuseInstall(next) || hasUninitializedOrigin(prev) != hasUninitializedOrigin(next) || hasUninitializedOrigin(prev) && (len(next.Attempts) < len(prev.Attempts) || prev.Attempts[0] != next.Attempts[0] || prev.OldRelease != next.OldRelease || prev.NewRelease != next.NewRelease || prev.OldUnitSHA256 != next.OldUnitSHA256 || prev.NewUnitSHA256 != next.NewUnitSHA256) {
				return errors.New("origin_immutable")
			}
			if reuseInstall(prev) && (!reuseInstall(next) || len(next.Attempts) < len(prev.Attempts) || prev.Attempts[0] != next.Attempts[0] || prev.OldRelease != next.OldRelease || prev.OldUnitSHA256 != next.OldUnitSHA256 || prev.NewRelease != next.NewRelease || prev.NewUnitSHA256 != next.NewUnitSHA256) {
				return errors.New("reuse_origin_immutable")
			}
			if prev.ID != next.ID || prev.CandidateMayHaveRun && !next.CandidateMayHaveRun {
				return errors.New("transaction_monotonicity")
			}
			if prev.CandidateMayHaveRun && (prev.SelectedRelease != next.SelectedRelease || prev.OldRelease != next.OldRelease || prev.NewRelease != next.NewRelease || prev.OldUnitSHA256 != next.OldUnitSHA256 || prev.NewUnitSHA256 != next.NewUnitSHA256) {
				return errors.New("may_have_run_identity_frozen")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		} else if hasUninitializedOrigin(next) {
			prior, e := uninitializedSource(c, next, c.ownership)
			if e != nil {
				return e
			}
			var a Activation
			if e = readRecord(c, "activation.json", &a); e != nil {
				return e
			}
			if a.State != "selected" || !matchingActivation(a, prior, c.ownership.InstallID) {
				return errors.New("uninitialized_admission_gate_mismatch")
			}
		}
		if next.Owner != c.owner {
			return errors.New("transaction_owner_mismatch")
		}
	}
	return atomicBytes(c.fs, path.Join(c.paths.Control, name), raw, 0600, true)
}
func (c *ownedCustody) LockExistingState() (io.Closer, error) {
	if e := c.guard(); e != nil {
		return nil, e
	}
	if c.state != nil {
		return nil, errors.New("state_lock_already_held")
	}
	name := path.Join(c.paths.Data, "state.json.lock")
	f, s, e := c.fs.Open(name)
	if errors.Is(e, os.ErrNotExist) {
		return nil, ErrStateLockMissing
	}
	if e != nil {
		return nil, e
	}
	root, e := c.fs.Stat(c.paths.Data)
	if e == nil {
		e = validateExistingLock(s, c.owner, root.Device)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	lock, e := c.fs.Lock(f)
	if e != nil {
		f.Close()
		return nil, e
	}
	again, e := c.fs.Stat(name)
	if e != nil || again != s {
		lock.Close()
		f.Close()
		return nil, errors.New("state_lock_replaced")
	}
	lease := &stateLease{lock: lock, file: f, custody: c, identity: s}
	c.state = lease
	return lease, nil
}
func (c *ownedCustody) cold() error {
	if e := c.guard(); e != nil {
		return e
	}
	if c.observe == nil {
		return ErrUnavailable
	}
	s, e := c.observe()
	if e != nil {
		return e
	}
	if e = requireStopped(c.operation != nil, c.state != nil && !c.state.closed, s); e != nil {
		return e
	}
	now, e := c.fs.Stat(path.Join(c.paths.Data, "state.json.lock"))
	if e != nil || now != c.state.identity {
		return errors.New("state_lock_replaced")
	}
	return nil
}
func (c *ownedCustody) ArchiveTerminal(tx Transaction) error {
	if e := c.guard(); e != nil {
		return e
	}
	if tx.TerminalStatus == "" {
		return errors.New("terminal_status_required")
	}
	raw, e := json.Marshal(tx)
	if e != nil {
		return e
	}
	if e = validateRecord("transaction.json", raw); e != nil {
		return e
	}
	pending, e := c.ReadRecord("transaction.json")
	if e != nil {
		return e
	}
	if !bytes.Equal(pending, raw) {
		return errors.New("terminal_record_mismatch")
	}
	target := path.Join(c.paths.Control, "transactions", tx.ID+".json")
	if old, e := readBounded(c.fs, target, transactionLimit); e == nil {
		if !bytes.Equal(old, raw) {
			return errors.New("terminal_history_conflict")
		}
	} else if errors.Is(e, os.ErrNotExist) {
		if e = atomicBytes(c.fs, target, raw, 0600, false); e != nil {
			return e
		}
	} else {
		return e
	}
	if e = establishPrivateDurability(c.fs, target, raw); e != nil {
		return e
	}
	if e = c.fs.Remove(path.Join(c.paths.Control, "transaction.json"), false); e != nil {
		return e
	}
	return c.fs.SyncDir(c.paths.Control)
}

func sameObject(a, b ObjectIdentity) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode && a.Kind == b.Kind && (a.Kind != "file" || a.Links == b.Links)
}

func openOwnedFS(fs fsAccess, paths Paths, owner Owner, purpose Purpose, observe func() (HostSnapshot, error)) (result *ownedCustody, err error) {
	return openOwnedFSWithTransaction(fs, paths, owner, purpose, observe, nil)
}
func openOwnedFSWithTransaction(fs fsAccess, paths Paths, owner Owner, purpose Purpose, observe func() (HostSnapshot, error), initial *Transaction) (result *ownedCustody, err error) {
	if initial != nil {
		if e := validateInitialTransaction(*initial, owner); e != nil {
			return nil, e
		}
	}
	durableID := ""
	defer func() {
		if err != nil && durableID != "" {
			err = &durableInstallError{ID: durableID, Cause: err}
		}
	}()
	changed := false
	defer func() {
		if changed {
			err = changesApplied(err)
		}
	}()
	c := &ownedCustody{fs: fs, paths: paths, owner: owner, observe: observe}
	targets := []string{paths.Control, path.Dir(paths.Releases), paths.Releases, paths.Data, paths.Activation, paths.Unit, paths.Unit + ".d"}
	existing := []bool{}
	for _, n := range targets {
		_, e := fs.Stat(n)
		if e == nil {
			existing = append(existing, true)
		} else if errors.Is(e, os.ErrNotExist) {
			existing = append(existing, false)
		} else {
			return nil, e
		}
	}
	if purpose == NewInstall {
		if e := validateAdoption(purpose, false, existing); e != nil {
			return nil, e
		}
		id, e := randomID()
		if e != nil {
			return nil, e
		}
		if e = fs.Mkdir(paths.Control, 0700, Owner{}); e != nil {
			return nil, e
		}
		changed = true
		if e = fs.SyncDir(path.Dir(paths.Control)); e != nil {
			return nil, e
		}
		identity, e := fs.Stat(paths.Control)
		if e != nil {
			return nil, e
		}
		c.ownership = OwnershipRecord{Format: "happy-ownership-v1", InstallID: id, Owner: owner, Paths: paths, Resources: []ResourceClaim{{Path: paths.Control, Intent: true, Observed: true, Identity: identity}}}
		fs.Anchor(paths.Control, identity)
		if e = c.persistOwnership(false); e != nil {
			return nil, e
		}
		if initial != nil {
			raw, e := json.Marshal(initial)
			if e != nil {
				return nil, e
			}
			if e = atomicBytes(fs, path.Join(paths.Control, "transaction.json"), raw, 0600, false); e != nil {
				return nil, e
			}
			durableID = initial.ID
			bootstrap, e := lockPrivateRecord(fs, path.Join(paths.Control, "transaction.json"), raw)
			if e != nil {
				return nil, e
			}
			defer func() {
				if ce := bootstrap.Close(); ce != nil {
					err = errors.Join(err, uncertainOutcome(ce), c.Close())
					result = nil
				}
			}()
			// Publication precedes bootstrap locking. A precise settlement may have
			// won that gap and recorded resources without rewriting the transaction.
			// Never replace its newer ownership with this creator's stale snapshot.
			current, e := readBounded(fs, path.Join(paths.Control, "ownership.json"), ownershipLimit)
			if e != nil || !bytes.Equal(current, mustJSON(c.ownership)) {
				return nil, errors.Join(errors.New("initial_ownership_changed_after_lock"), e)
			}
			if e = fs.Check(); e != nil {
				return nil, e
			}
			stillAbsent := append([]string{}, targets[1:]...)
			for _, resource := range initialResources(paths, owner) {
				stillAbsent = append(stillAbsent, resource.name)
			}
			for _, name := range stillAbsent {
				if _, e = fs.Stat(name); !errors.Is(e, os.ErrNotExist) {
					return nil, errors.Join(errors.New("initial_resource_changed_after_lock"), e)
				}
			}
		}
		// Every descendant/resource creation has a durable intent first. Missing
		// observations never grant permission to adopt an object on the next call.
		for _, resource := range []struct {
			name      string
			mode      uint32
			owner     Owner
			directory bool
		}{{path.Join(paths.Control, "operation.lock"), 0600, Owner{}, false}, {path.Dir(paths.Releases), 0755, Owner{}, true}, {paths.Releases, 0755, Owner{}, true}, {paths.Data, 0700, owner, true}, {path.Join(paths.Control, "backups"), 0700, Owner{}, true}, {path.Join(paths.Control, "transactions"), 0700, Owner{}, true}} {
			c.ownership.Resources = append(c.ownership.Resources, ResourceClaim{Path: resource.name, Intent: true})
			if e = c.persistOwnership(true); e != nil {
				c.Close()
				return nil, e
			}
			if resource.directory {
				e = fs.Mkdir(resource.name, resource.mode, resource.owner)
			} else {
				var f *os.File
				f, e = fs.Create(resource.name, resource.mode)
				if e == nil {
					e = fs.SyncFile(f)
					if e == nil {
						var lock io.Closer
						lock, e = fs.Lock(f)
						if e == nil {
							c.operation = &fileLockLease{lock: lock, file: f}
						}
					}
					if e != nil {
						f.Close()
					}
				}
			}
			if e != nil {
				c.Close()
				return nil, e
			}
			if e = fs.SyncDir(path.Dir(resource.name)); e != nil {
				c.Close()
				return nil, e
			}
			identity, e = fs.Stat(resource.name)
			if e != nil {
				c.Close()
				return nil, e
			}
			last := len(c.ownership.Resources) - 1
			c.ownership.Resources[last].Observed = true
			c.ownership.Resources[last].Identity = identity
			fs.Anchor(resource.name, identity)
			if e = c.persistOwnership(true); e != nil {
				c.Close()
				return nil, e
			}
		}
	} else {
		if e := validateAdoption(purpose, existing[0], existing); e != nil {
			return nil, e
		}
		raw, e := readBounded(fs, path.Join(paths.Control, "ownership.json"), ownershipLimit)
		if e != nil {
			return nil, errors.New("ownership_record_required")
		}
		if e = validateRecord("ownership.json", raw); e != nil {
			return nil, e
		}
		if e = decodeClosed(raw, ownershipLimit, &c.ownership); e != nil {
			return nil, e
		}
		if c.ownership.Owner != owner || c.ownership.Paths != paths {
			return nil, errors.New("ownership_identity_mismatch")
		}
		allowed := map[string]bool{paths.Control: true, path.Dir(paths.Releases): true, paths.Releases: true, paths.Data: true, path.Join(paths.Control, "backups"): true, path.Join(paths.Control, "transactions"): true, path.Join(paths.Control, "operation.lock"): true}
		if len(c.ownership.Resources) != len(allowed) {
			return nil, errors.New("ownership_incomplete")
		}
		for _, claim := range c.ownership.Resources {
			if !allowed[claim.Path] || !claim.Observed {
				return nil, errors.New("ownership_incomplete")
			}
			actual, e := fs.Stat(claim.Path)
			if e != nil || !sameObject(actual, claim.Identity) {
				return nil, errors.New("owned_resource_replaced")
			}
			fs.Anchor(claim.Path, actual)
		}
		f, s, e := fs.Open(path.Join(paths.Control, "operation.lock"))
		if e != nil {
			return nil, e
		}
		if e = validateObject(s, 0, 0, 0600, "file", s.Device, false); e != nil {
			f.Close()
			return nil, e
		}
		lock, e := fs.Lock(f)
		if e != nil {
			f.Close()
			return nil, e
		}
		c.operation = &fileLockLease{lock: lock, file: f}
		if e = fs.Check(); e != nil {
			c.Close()
			return nil, e
		}
	}
	return c, nil
}
func (c *ownedCustody) persistOwnership(replace bool) error {
	raw, e := json.Marshal(c.ownership)
	if e != nil {
		return e
	}
	if e = validateRecord("ownership.json", raw); e != nil {
		return e
	}
	return atomicBytes(c.fs, path.Join(c.paths.Control, "ownership.json"), raw, 0600, replace)
}

type fileLockLease struct {
	lock io.Closer
	file *os.File
}

func (l *fileLockLease) Close() error { return errors.Join(l.lock.Close(), l.file.Close()) }

// A visible record may be the result of an earlier uncertain rename. Sync the
// exact descriptor and its directory, then recheck name/content before acting.
func establishPrivateDurability(fs fsAccess, target string, want []byte) error {
	f, initial, e := fs.Open(target)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = validateObject(initial, 0, 0, 0600, "file", initial.Device, false); e != nil {
		return e
	}
	if initial.Size != int64(len(want)) {
		return errors.New("private_record_changed")
	}
	expected := digest(want)
	got, e := hashFile(f, initial.Size)
	if e != nil || got != expected {
		return errors.New("private_record_changed")
	}
	if e = fs.SyncFile(f); e != nil {
		return fmt.Errorf("private_record_durability_unconfirmed: %w", e)
	}
	if e = fs.SyncDir(path.Dir(target)); e != nil {
		return fmt.Errorf("private_record_durability_unconfirmed: %w", e)
	}
	named, e := fs.Stat(target)
	if e != nil || named != initial {
		return errors.New("private_record_changed")
	}
	got, e = hashFile(f, initial.Size)
	if e != nil || got != expected {
		return errors.New("private_record_changed")
	}
	return nil
}

// validateBackupReceipt is shared by disjoint envelope/record types. It
// validates receipt fields only, never the existence or bytes of a backup.
func validateBackupReceipt(v BackupReceipt) error {
	if !validID(v.ID) || !hashPattern.MatchString(v.InventorySHA256) ||
		!hashPattern.MatchString(v.MetadataSHA256) || v.Bytes < 0 || v.Bytes > maxBackupBytes || v.EntryCount > maxBackupEntries {
		return errors.New("invalid_backup_receipt")
	}
	return nil
}
