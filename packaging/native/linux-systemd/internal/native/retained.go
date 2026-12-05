package native

import (
	"errors"
	"os"
	"path"
	"strings"
)

const retainedLimit = 16 << 10

type RetainedRecord struct {
	Format               string          `json:"format"`
	InstallID            string          `json:"installID"`
	Owner                Owner           `json:"owner"`
	DataPath             string          `json:"dataPath"`
	Release              ReleaseIdentity `json:"release"`
	UnitSHA256           string          `json:"unitSHA256"`
	RemovalTransactionID string          `json:"removalTransactionID"`
	RemovalIntent        string          `json:"removalIntent"`
	RemovalIntentSHA256  string          `json:"removalIntentSHA256"`
}

func retainedName(id string) string { return "transactions/retained-" + id + ".json" }
func isRetainedName(n string) bool {
	return strings.HasPrefix(n, "transactions/retained-") && strings.HasSuffix(n, ".json") && validID(strings.TrimSuffix(strings.TrimPrefix(n, "transactions/retained-"), ".json"))
}
func validateRetained(r RetainedRecord) error {
	if r.Format != "happy-retained-v1" || !validID(r.InstallID) || !validID(r.RemovalTransactionID) || r.Owner.UID == 0 || r.Owner.GID == 0 || !accountName.MatchString(r.Owner.Name) || r.DataPath != ProductionPaths().Data || !hashPattern.MatchString(r.UnitSHA256) || !hashPattern.MatchString(r.RemovalIntentSHA256) || r.RemovalIntent != removalIntentName(r.RemovalTransactionID, r.Release.ManifestSHA256) || !isRemovalIntentName(r.RemovalIntent) {
		return errors.New("retained_record_invalid")
	}
	return nil
}
func removalTransaction(tx Transaction) bool {
	if tx.Operation == "uninstall" {
		return true
	}
	if tx.Operation != "install" || tx.OldRelease != (ReleaseIdentity{}) || tx.CandidateMayHaveRun || tx.SelectedRelease != tx.NewRelease || len(tx.Attempts) == 0 {
		return false
	}
	a := tx.Attempts[len(tx.Attempts)-1]
	return a.Action == FinishUninstall && a.Intent == "remove-release"
}

// Source provenance is read by exact transaction binding, never by directory
// discovery. A valid retained record alone does not prove present root absence.
func retainedProvenance(v OwnedReader, id string, own OwnershipRecord) (RetainedRecord, Release, error) {
	var r RetainedRecord
	var zero Release
	if !validID(id) {
		return r, zero, errors.New("removal_transaction_required")
	}
	if e := readRecord(v, retainedName(id), &r); e != nil {
		return r, zero, e
	}
	if r.RemovalTransactionID != id || r.InstallID != own.InstallID || r.Owner != own.Owner || r.DataPath != own.Paths.Data {
		return r, zero, errors.New("retained_owner_mismatch")
	}
	var tx Transaction
	if e := readRecord(v, path.Join("transactions", id+".json"), &tx); e != nil {
		return r, zero, e
	}
	if e := validateTransaction(tx, own.Owner); e != nil {
		return r, zero, e
	}
	if tx.ID != id || !removalTransaction(tx) || tx.TerminalStatus != "removed_data_retained" || tx.Phase != "completed" || tx.GateState != "blocked" || tx.DesiredRunning || tx.DesiredBoot || tx.SelectedRelease != r.Release || selectedUnitHash(tx) != r.UnitSHA256 {
		return r, zero, errors.New("retained_transaction_mismatch")
	}
	raw, e := v.ReadRecord(r.RemovalIntent)
	if e != nil {
		return r, zero, e
	}
	if digest(raw) != r.RemovalIntentSHA256 {
		return r, zero, errors.New("retained_intent_changed")
	}
	var in ReleaseRemovalIntent
	if e = decodeClosed(raw, removalIntentLimit, &in); e != nil {
		return r, zero, e
	}
	if in.InstallID != r.InstallID || in.TransactionID != id || in.Release != r.Release {
		return r, zero, errors.New("retained_intent_mismatch")
	}
	m, e := validateRemovalIntent(in)
	if e != nil {
		return r, zero, e
	}
	return r, manifestRelease(m, r.Release.ManifestSHA256, r.Release.Directory), nil
}
func (c *ownedCustody) publishRetained(name string, raw []byte) error {
	if e := validateRecord(name, raw); e != nil {
		return e
	}
	if e := c.removalGuard(); e != nil {
		return e
	}
	var r RetainedRecord
	_ = decodeClosed(raw, retainedLimit, &r)
	var tx Transaction
	if e := readRecord(c, "transaction.json", &tx); e != nil {
		return e
	}
	if !removalTransaction(tx) || tx.TerminalStatus != "" || r.RemovalTransactionID != tx.ID || r.Release != tx.SelectedRelease || r.UnitSHA256 != selectedUnitHash(tx) || r.InstallID != c.ownership.InstallID || r.Owner != c.owner {
		return errors.New("retained_publication_scope")
	}
	_, complete, e := c.VerifyRemoval(tx.SelectedRelease, tx.ID)
	if e != nil {
		return e
	}
	if !complete {
		return errors.New("release_removal_incomplete")
	}
	intent, e := c.ReadRecord(r.RemovalIntent)
	if e != nil {
		return e
	}
	if digest(intent) != r.RemovalIntentSHA256 {
		return errors.New("retained_intent_changed")
	}
	if _, e = c.fs.Stat(r.Release.Directory); !errors.Is(e, os.ErrNotExist) {
		return errors.New("release_removal_incomplete")
	}
	if _, e = c.fs.Stat(c.paths.Unit); !errors.Is(e, os.ErrNotExist) {
		return errors.New("unit_removal_incomplete")
	}
	target := path.Join(c.paths.Control, name)
	if old, e := c.ReadRecord(name); e == nil {
		if !sameRaw(old, raw) {
			return errors.New("retained_history_conflict")
		}
	} else if errors.Is(e, os.ErrNotExist) {
		if e = atomicBytes(c.fs, target, raw, 0600, false); e != nil {
			return e
		}
	} else {
		return e
	}
	return establishPrivateDurability(c.fs, target, raw)
}

// VerifyRemoval is read-only. The boolean proves root absence, not merely a
// missing manifest. Before an intent exists only a complete original release
// can be returned, and the boolean is always false.
func (v *ownedReader) VerifyRemoval(r ReleaseIdentity, id string) (Release, bool, error) {
	if e := v.fs.Check(); e != nil {
		return Release{}, false, e
	}
	c := ownedCustody{fs: v.fs, paths: v.paths, owner: v.owner, ownership: v.ownership}
	return c.verifyRemoval(r, id)
}
func (c *ownedCustody) VerifyRemoval(r ReleaseIdentity, id string) (Release, bool, error) {
	if e := c.guard(); e != nil {
		return Release{}, false, e
	}
	return c.verifyRemoval(r, id)
}
func (c *ownedCustody) verifyRemoval(r ReleaseIdentity, id string) (Release, bool, error) {
	var zero Release
	if !validID(id) {
		return zero, false, errors.New("removal_transaction_required")
	}
	var tx Transaction
	raw, e := readBounded(c.fs, path.Join(c.paths.Control, "transaction.json"), transactionLimit)
	if e == nil {
		e = decodeClosed(raw, transactionLimit, &tx)
	}
	if errors.Is(e, os.ErrNotExist) || e == nil && tx.ID != id {
		raw, e = readBounded(c.fs, path.Join(c.paths.Control, "transactions", id+".json"), transactionLimit)
		if e == nil {
			e = decodeClosed(raw, transactionLimit, &tx)
		}
	}
	if e != nil {
		return zero, false, e
	}
	if e = validateTransaction(tx, c.owner); e != nil {
		return zero, false, e
	}
	if tx.ID != id || !removalTransaction(tx) || tx.SelectedRelease != r {
		return zero, false, errors.New("removal_transaction_mismatch")
	}
	name := removalIntentName(id, r.ManifestSHA256)
	raw, e = readBounded(c.fs, path.Join(c.paths.Control, name), removalIntentLimit)
	if errors.Is(e, os.ErrNotExist) && tx.TerminalStatus == "" {
		release, e := c.verifyReleaseIdentity(r)
		return release, false, e
	}
	if e != nil {
		return zero, false, e
	}
	if e = validateRecord(name, raw); e != nil {
		return zero, false, e
	}
	var in ReleaseRemovalIntent
	_ = decodeClosed(raw, removalIntentLimit, &in)
	if in.TransactionID != id || in.InstallID != c.ownership.InstallID || in.Release != r {
		return zero, false, errors.New("removal_intent_mismatch")
	}
	m, e := validateRemovalIntent(in)
	if e != nil {
		return zero, false, e
	}
	if e = c.verifyRemovalRemainder(in, true); e != nil {
		return zero, false, e
	}
	_, e = c.fs.Stat(r.Directory)
	absent := errors.Is(e, os.ErrNotExist)
	if e != nil && !absent {
		return zero, false, e
	}
	if e = c.fs.Check(); e != nil {
		return zero, false, e
	}
	return manifestRelease(m, r.ManifestSHA256, r.Directory), absent, nil
}
func (c *ownedCustody) initialRemovalScope(tx Transaction) error {
	if tx.Operation != "install" || tx.OldRelease != (ReleaseIdentity{}) || !removalTransaction(tx) || tx.CandidateMayHaveRun || tx.DesiredRunning || tx.DesiredBoot || tx.Owner != c.owner {
		return errors.New("initial_removal_scope")
	}
	if len(c.ownership.Resources) != len(initialResources(c.paths, c.owner))+1 {
		return errors.New("initial_ownership_incomplete")
	}
	if _, e := readOwnedFS(c.fs, c.paths, c.owner); e != nil {
		return e
	}
	names, e := c.fs.Names(c.paths.Data)
	if e != nil {
		return e
	}
	if len(names) != 0 {
		return errors.New("initial_removal_product_content")
	}
	return nil
}
