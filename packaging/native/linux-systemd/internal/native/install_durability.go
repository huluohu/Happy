package native

import (
	"bytes"
	"errors"
	"os"
	"path"
	"sort"
)

// EstablishInstallDurability proves publication durability for one current
// initial installation, including names left visible after an uncertain fsync.
// Its inode evidence covers this call, not the earlier crash/failure window.
// Exact journal/ownership and manifest/unit content remain the reuse authority.
func (c *ownedCustody) EstablishInstallDurability(release Release, unitSHA256 string) (err error) {
	if e := c.unitMutation(); e != nil {
		return e
	}
	raw, e := c.ReadRecord("transaction.json")
	if e != nil {
		return e
	}
	var tx Transaction
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		return e
	}
	if e = validateTransaction(tx, c.owner); e != nil {
		return e
	}
	if tx.Operation != "install" || tx.TerminalStatus != "" || tx.CandidateMayHaveRun || tx.DesiredRunning || tx.DesiredBoot || (!reuseInstall(tx) && (tx.OldRelease != (ReleaseIdentity{}) || tx.OldUnitSHA256 != "")) || tx.SelectedRelease != tx.NewRelease || tx.NewRelease != releaseIdentity(release) || tx.NewUnitSHA256 != unitSHA256 || tx.GateState != "blocked" {
		return errors.New("initial_durability_transaction_mismatch")
	}
	if reuseInstall(tx) {
		if e = verifyReuseProgress(c, tx); e != nil {
			return e
		}
		if e = c.cold(); e != nil {
			return e
		}
	}
	var gate Activation
	if e = readRecord(c, "activation.json", &gate); e != nil {
		return e
	}
	if gate.State != "blocked" || !matchingActivation(gate, tx, c.ownership.InstallID) {
		return errors.New("initial_durability_gate_mismatch")
	}
	var receipt InstallationReceipt
	if e = readRecord(c, "receipt.json", &receipt); e == nil {
		if !reuseInstall(tx) && (receipt.InstallID != c.ownership.InstallID || receipt.Owner != c.owner || receipt.Release != tx.NewRelease || receipt.UnitSHA256 != unitSHA256 || receipt.RetainedData) {
			return errors.New("initial_durability_receipt_mismatch")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	checkStopped := func() error {
		if e := c.unitMutation(); e != nil {
			return e
		}
		names, e := c.fs.Names(c.paths.Data)
		if e != nil {
			return e
		}
		if !reuseInstall(tx) && len(names) != 0 {
			return errors.New("initial_install_product_content_refused")
		}
		s, e := c.observe()
		if e != nil {
			return e
		}
		if s.Unit.UnitFileState != "" && s.Unit.UnitFileState != "disabled" {
			return errors.New("initial_install_must_be_disabled")
		}
		return validateStoppedObservation(s)
	}
	if e = checkStopped(); e != nil {
		return e
	}
	verified, e := c.VerifyRelease(tx.NewRelease)
	if e != nil {
		return e
	}
	unit, e := RenderUnit(verified, c.owner)
	if e != nil || digest(unit) != unitSHA256 {
		return errors.New("initial_durability_unit_mismatch")
	}
	dirs, e := removalDirectories(verified.Manifest)
	if e != nil {
		return e
	}
	for i, d := range dirs {
		dirs[i] = path.Join(verified.Directory, d)
	}
	dirs = append(dirs, verified.Directory)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	dirs = append(dirs, c.paths.Releases, path.Dir(c.paths.Unit))
	directoryIDs := make(map[string]ObjectIdentity, len(dirs))
	for _, name := range dirs {
		id, e := c.fs.Stat(name)
		if e != nil {
			return e
		}
		if id.Kind != "directory" || id.UID != 0 || id.GID != 0 || id.Inode == 0 || id.Mode&07022 != 0 {
			return errors.New("initial_durability_directory_untrusted")
		}
		if name != c.paths.Releases && name != path.Dir(c.paths.Unit) && id.Mode != 0755 {
			return errors.New("initial_durability_directory_mode")
		}
		directoryIDs[name] = id
	}
	type pinned struct {
		name     string
		file     *os.File
		identity ObjectIdentity
		hash     string
	}
	files := make([]pinned, 0, len(verified.Manifest.Files)+2)
	defer func() {
		for _, p := range files {
			err = errors.Join(err, uncertainOutcome(p.file.Close()))
		}
	}()
	pin := func(name string, mode uint32, size int64, hash string, dev uint64) error {
		f, id, e := c.fs.Open(name)
		if e != nil {
			return e
		}
		files = append(files, pinned{name, f, id, hash})
		if e = validateObject(id, 0, 0, mode, "file", dev, false); e != nil {
			return e
		}
		if id.Size != size {
			return errors.New("initial_durability_size_changed")
		}
		got, e := hashFile(f, size)
		if e != nil || got != hash {
			return errors.Join(errors.New("initial_durability_content_changed"), e)
		}
		named, e := c.fs.Stat(name)
		if e != nil || named != id {
			return errors.Join(errors.New("initial_durability_name_changed"), e)
		}
		return nil
	}
	manifest, e := readBounded(c.fs, path.Join(verified.Directory, "manifest.json"), maxManifestBytes)
	if e != nil {
		return e
	}
	if e = pin(path.Join(verified.Directory, "manifest.json"), 0644, int64(len(manifest)), verified.ManifestSHA256, directoryIDs[c.paths.Releases].Device); e != nil {
		return e
	}
	for _, v := range verified.Manifest.Files {
		if e = pin(path.Join(verified.Directory, v.Path), v.Mode, v.Size, v.SHA256, directoryIDs[c.paths.Releases].Device); e != nil {
			return e
		}
	}
	if e = pin(c.paths.Unit, 0644, int64(len(unit)), unitSHA256, directoryIDs[path.Dir(c.paths.Unit)].Device); e != nil {
		return e
	}
	checkNames := func() error {
		if e := c.guard(); e != nil {
			return e
		}
		for _, name := range dirs {
			id, e := c.fs.Stat(name)
			if e != nil || id != directoryIDs[name] {
				return errors.Join(errors.New("initial_durability_directory_changed"), e)
			}
		}
		for _, p := range files {
			named, e := c.fs.Stat(p.name)
			if e != nil || named != p.identity {
				return errors.Join(errors.New("initial_durability_name_changed"), e)
			}
			got, e := hashFile(p.file, p.identity.Size)
			if e != nil || got != p.hash {
				return errors.Join(errors.New("initial_durability_content_changed"), e)
			}
			named, e = c.fs.Stat(p.name)
			if e != nil || named != p.identity {
				return errors.Join(errors.New("initial_durability_name_changed"), e)
			}
		}
		current, e := c.ReadRecord("transaction.json")
		if e != nil || !bytes.Equal(current, raw) {
			return errors.Join(errors.New("initial_durability_transaction_changed"), e)
		}
		var currentGate Activation
		if e = readRecord(c, "activation.json", &currentGate); e != nil {
			return e
		}
		if currentGate != gate {
			return errors.New("initial_durability_gate_changed")
		}
		return nil
	}
	if e = checkNames(); e != nil {
		return e
	}
	for _, p := range files {
		if e = c.fs.SyncFile(p.file); e != nil {
			return uncertainOutcome(e)
		}
	}
	// SyncDir pins the opened directory for fsync. Captured directory identities
	// and every open file remain checked across all child and publication syncs.
	for _, name := range dirs {
		id, e := c.fs.Stat(name)
		if e != nil || id != directoryIDs[name] {
			return uncertainOutcome(errors.Join(errors.New("initial_durability_directory_changed"), e))
		}
		if e = c.fs.SyncDir(name); e != nil {
			return uncertainOutcome(e)
		}
	}
	if e = checkNames(); e != nil {
		return uncertainOutcome(e)
	}
	if _, e = c.VerifyRelease(tx.NewRelease); e != nil {
		return uncertainOutcome(e)
	}
	if e = checkNames(); e != nil {
		return uncertainOutcome(e)
	}
	return checkStopped()
}
