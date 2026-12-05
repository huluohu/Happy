package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
)

type initialResource struct {
	name      string
	mode      uint32
	owner     Owner
	directory bool
}

func initialResources(p Paths, o Owner) []initialResource {
	return []initialResource{{path.Join(p.Control, "operation.lock"), 0600, Owner{}, false}, {path.Dir(p.Releases), 0755, Owner{}, true}, {p.Releases, 0755, Owner{}, true}, {p.Data, 0700, o, true}, {path.Join(p.Control, "backups"), 0700, Owner{}, true}, {path.Join(p.Control, "transactions"), 0700, Owner{}, true}}
}
func validateInitialTransaction(tx Transaction, o Owner) error {
	if e := validateTransaction(tx, o); e != nil {
		return e
	}
	if tx.Operation != "install" || tx.Phase != "stage_intent" || tx.OldRelease != (ReleaseIdentity{}) || tx.OldUnitSHA256 != "" || tx.SelectedRelease != tx.NewRelease || tx.CandidateMayHaveRun || tx.DesiredRunning || tx.DesiredBoot || tx.GateState != "blocked" || tx.TerminalStatus != "" || len(tx.Attempts) != 0 {
		return errors.New("invalid_initial_transaction")
	}
	// The full manifest is supplied later by the same pinned bundle, but its
	// identity and deterministic target are closed before initial side effects.
	if !validID(tx.NewRelease.ID) || !hashPattern.MatchString(tx.NewRelease.BinarySHA256) || !hashPattern.MatchString(tx.NewRelease.HelperSHA256) || !hashPattern.MatchString(tx.NewRelease.ManifestSHA256) || !hashPattern.MatchString(tx.NewUnitSHA256) || tx.NewRelease.Directory != path.Join(ProductionPaths().Releases, tx.NewRelease.ID+"-"+tx.NewRelease.BinarySHA256[:16]) {
		return errors.New("invalid_initial_release")
	}
	return nil
}

type durableInstallError struct {
	ID    string
	Cause error
}

func (e *durableInstallError) Error() string { return "durable_initial_transaction_pending" }
func (e *durableInstallError) Unwrap() error { return e.Cause }

func openInitialSettlementFS(fs fsAccess, p Paths, o Owner, id string, observe func() (HostSnapshot, error)) (result *ownedCustody, err error) {
	if !validID(id) {
		return nil, errors.New("transaction_id_required")
	}
	v, e := readOwnedFS(fs, p, o)
	if e != nil {
		return nil, e
	}
	var tx Transaction
	raw, e := v.ReadRecord("transaction.json")
	if e != nil {
		return nil, e
	}
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		return nil, e
	}
	if e = validateTransaction(tx, o); e != nil {
		return nil, e
	}
	if tx.ID != id || tx.Operation != "install" || tx.CandidateMayHaveRun || tx.OldRelease != (ReleaseIdentity{}) || tx.SelectedRelease != tx.NewRelease || tx.TerminalStatus != "" {
		return nil, errors.New("initial_transaction_mismatch")
	}
	// Validate already visible installation artifacts before completing any
	// absent resource. An exact journal never grants permission to overwrite drift.
	if unit, ue := v.ReadUnit(); ue == nil {
		if digest(unit) != tx.NewUnitSHA256 {
			return nil, errors.New("initial_unit_changed")
		}
	} else if !errors.Is(ue, os.ErrNotExist) {
		return nil, ue
	}
	var receipt InstallationReceipt
	if re := readRecord(v, "receipt.json", &receipt); re == nil {
		if receipt.Owner != o || receipt.InstallID != v.ownership.InstallID || receipt.Release != tx.NewRelease || receipt.UnitSHA256 != tx.NewUnitSHA256 || receipt.RetainedData {
			return nil, errors.New("initial_receipt_mismatch")
		}
	} else if !errors.Is(re, os.ErrNotExist) {
		return nil, re
	}
	var gate Activation
	if ge := readRecord(v, "activation.json", &gate); ge == nil {
		if ge = verifyObservedGate(v, tx, receipt, gate, v.ownership.InstallID); ge != nil {
			return nil, ge
		}
	} else if !errors.Is(ge, os.ErrNotExist) {
		return nil, ge
	}
	if _, re := fs.Stat(tx.NewRelease.Directory); re == nil {
		if _, re = v.VerifyRelease(tx.NewRelease); re != nil {
			return nil, re
		}
	} else if !errors.Is(re, os.ErrNotExist) {
		return nil, re
	}
	if observe == nil {
		return nil, ErrUnavailable
	}
	s, e := observe()
	if e != nil {
		return nil, e
	}
	if e = validateStoppedObservation(s); e != nil {
		return nil, e
	}
	if s.Unit.UnitFileState != "" && s.Unit.UnitFileState != "disabled" {
		return nil, errors.New("initial_install_must_be_disabled")
	}
	if names, e := fs.Names(p.Data); e == nil && len(names) != 0 {
		return nil, errors.New("initial_install_product_content_refused")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	c := &ownedCustody{fs: fs, paths: p, owner: o, ownership: v.ownership, observe: observe}
	// The initial transaction is the only already-existing immutable lock anchor
	// before operation.lock is created. Its inode must remain named and exact.
	if len(v.ownership.Resources) > 1 && v.ownership.Resources[1].Observed {
		if e = c.openOperationLock(); e != nil {
			return nil, e
		}
	} else {
		bootstrap, e := lockPrivateRecord(fs, path.Join(p.Control, "transaction.json"), raw)
		if e != nil {
			return nil, e
		}
		defer func() {
			if ce := bootstrap.Close(); ce != nil {
				err = errors.Join(err, uncertainOutcome(ce), c.Close())
				result = nil
			}
		}()
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, c.Close())
		}
	}()
	current, e := readBounded(fs, path.Join(p.Control, "ownership.json"), ownershipLimit)
	if e != nil || !bytes.Equal(current, mustJSON(v.ownership)) {
		return nil, errors.New("initial_ownership_changed_after_lock")
	}
	current, e = readBounded(fs, path.Join(p.Control, "transaction.json"), transactionLimit)
	if e != nil || !bytes.Equal(current, raw) {
		return nil, errors.New("initial_transaction_changed_after_lock")
	}
	// Before a new descendant, re-establish the exact initial provenance; no
	// transient read or installID substitutes for the matching transaction.
	if e = establishPrivateDurability(fs, path.Join(p.Control, "ownership.json"), mustJSON(v.ownership)); e != nil {
		return nil, e
	}
	if e = establishPrivateDurability(fs, path.Join(p.Control, "transaction.json"), raw); e != nil {
		return nil, e
	}
	for i, r := range initialResources(p, o) {
		index := i + 1
		if index < len(c.ownership.Resources) && c.ownership.Resources[index].Observed {
			if !r.directory && c.operation == nil {
				if e = c.openOperationLock(); e != nil {
					return nil, e
				}
			}
			continue
		}
		if index == len(c.ownership.Resources) {
			c.ownership.Resources = append(c.ownership.Resources, ResourceClaim{Path: r.name, Intent: true})
			if e = c.persistOwnership(true); e != nil {
				return nil, e
			}
		}
		if _, e = fs.Stat(r.name); !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("unobserved_existing_resource_refused")
		}
		if r.directory {
			e = fs.Mkdir(r.name, r.mode, r.owner)
		} else {
			var f *os.File
			f, e = fs.Create(r.name, r.mode)
			if e == nil {
				e = errors.Join(fs.SyncFile(f), f.Close())
			}
		}
		if e != nil {
			return nil, changesApplied(e)
		}
		if e = fs.SyncDir(path.Dir(r.name)); e != nil {
			return nil, changesApplied(e)
		}
		identity, e := fs.Stat(r.name)
		if e != nil {
			return nil, changesApplied(e)
		}
		c.ownership.Resources[index].Observed = true
		c.ownership.Resources[index].Identity = identity
		fs.Anchor(r.name, identity)
		if e = c.persistOwnership(true); e != nil {
			return nil, e
		}
		if !r.directory {
			if e = c.openOperationLock(); e != nil {
				return nil, e
			}
		}
	}
	if e = c.guard(); e != nil {
		return nil, e
	}
	return c, nil
}
func mustJSON(v any) []byte { raw, _ := json.Marshal(v); return raw }
func (c *ownedCustody) openOperationLock() error {
	f, id, e := c.fs.Open(path.Join(c.paths.Control, "operation.lock"))
	if e != nil {
		return e
	}
	if e = validateObject(id, 0, 0, 0600, "file", id.Device, false); e != nil {
		f.Close()
		return e
	}
	var lock io.Closer
	lock, e = c.fs.Lock(f)
	if e != nil {
		f.Close()
		return e
	}
	c.operation = &fileLockLease{lock: lock, file: f}
	return c.fs.Check()
}

func lockPrivateRecord(fs fsAccess, name string, want []byte) (io.Closer, error) {
	file, identity, e := fs.Open(name)
	if e != nil {
		return nil, e
	}
	fail := func(e error) (io.Closer, error) { return nil, errors.Join(e, file.Close()) }
	if e = validateObject(identity, 0, 0, 0600, "file", identity.Device, false); e != nil {
		return fail(e)
	}
	lock, e := fs.Lock(file)
	if e != nil {
		return fail(e)
	}
	after, e := fs.Stat(name)
	sum, he := hashFile(file, identity.Size)
	if e != nil || he != nil || identity != after || identity.Size != int64(len(want)) || sum != digest(want) {
		return fail(errors.Join(errors.New("initial_lock_record_changed"), lock.Close(), e, he))
	}
	return &fileLockLease{lock: lock, file: file}, nil
}
