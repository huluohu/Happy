package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path"
	"sort"
)

const candidatePublicationLimit = 4 << 20

// Immutable evidence of one actual upgrade publication, not permission to run
// it or adopt another directory. Existing record formats and APIs are unchanged.
type candidatePublication struct {
	Format        string          `json:"format"`
	InstallID     string          `json:"installID"`
	Owner         Owner           `json:"owner"`
	TransactionID string          `json:"transactionID"`
	Release       ReleaseIdentity `json:"release"`
	ArchiveSHA256 string          `json:"archiveSHA256"`
	Root          ObjectIdentity  `json:"root"`
	Files         []RemovalObject `json:"files"`
	Directories   []RemovalObject `json:"directories"`
}

func candidatePublicationName(r ReleaseIdentity, root ObjectIdentity) string {
	raw, _ := json.Marshal(struct {
		Release ReleaseIdentity `json:"release"`
		Root    ObjectIdentity  `json:"root"`
	}{r, root})
	return path.Join("transactions", "candidate-"+digest(raw)+".json")
}

// Only the fresh, pre-quiesce upgrade scope may publish or reuse a candidate.
func (c *ownedCustody) candidateScope(r Release) (Transaction, []byte, error) {
	var tx Transaction
	raw, e := c.ReadRecord("transaction.json")
	if e != nil {
		return tx, nil, e
	}
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		return tx, nil, e
	}
	if e = validateTransaction(tx, c.owner); e != nil {
		return tx, nil, e
	}
	if tx.Operation != "upgrade" || tx.Phase != "validated" || tx.TerminalStatus != "" || tx.CandidateMayHaveRun || tx.SelectedRelease != tx.OldRelease || tx.NewRelease != releaseIdentity(r) || tx.NewRelease == tx.OldRelease || len(tx.Attempts) != 0 || tx.GateState != "blocked" {
		return tx, nil, errors.New("candidate_publication_scope")
	}
	v, e := readOwnedFS(c.fs, c.paths, c.owner)
	if e != nil {
		return tx, nil, e
	}
	if len(v.ownership.Resources) != len(initialResources(c.paths, c.owner))+1 {
		return tx, nil, errors.New("candidate_original_ownership_incomplete")
	}
	for _, claim := range v.ownership.Resources {
		if !claim.Observed {
			return tx, nil, errors.New("candidate_original_ownership_incomplete")
		}
	}
	if v.ownership.InstallID != c.ownership.InstallID {
		return tx, nil, errors.New("candidate_original_owner_changed")
	}
	receipt, _, _, e := established(c, c.owner)
	if e != nil {
		return tx, nil, e
	}
	if receipt.InstallID != c.ownership.InstallID || receipt.Release != tx.OldRelease || receipt.UnitSHA256 != tx.OldUnitSHA256 {
		return tx, nil, errors.New("candidate_old_selection_mismatch")
	}
	unit, e := RenderUnit(r, c.owner)
	if e != nil || digest(unit) != tx.NewUnitSHA256 {
		return tx, nil, errors.New("candidate_unit_mismatch")
	}
	return tx, raw, nil
}

func candidateMembers(b *VerifiedBundle) []FileRecord {
	files := []FileRecord{{Path: "manifest.json", SHA256: b.ManifestSHA256, Size: -1, Mode: 0644}}
	return append(files, b.Manifest.Files...)
}

func validateCandidatePublication(p candidatePublication, b *VerifiedBundle) error {
	r := bundleRelease(b)
	if p.Format != "happy-candidate-publication-v1" || !validID(p.InstallID) || !validID(p.TransactionID) || !accountName.MatchString(p.Owner.Name) || p.Owner.UID == 0 || p.Owner.GID == 0 || p.Release != releaseIdentity(r) || p.ArchiveSHA256 != b.ArchiveSHA256 {
		return errors.New("candidate_publication_identity")
	}
	if e := validateObject(p.Root, 0, 0, 0755, "directory", p.Root.Device, false); e != nil {
		return e
	}
	members := candidateMembers(b)
	if len(p.Files) > maxMembers || len(p.Files) != len(members) {
		return errors.New("candidate_publication_file_set")
	}
	for i, v := range members {
		item := p.Files[i]
		if item.Path != v.Path || (v.Size >= 0 && item.Identity.Size != v.Size) || (v.Path == "manifest.json" && (item.Identity.Size <= 0 || item.Identity.Size > maxManifestBytes)) {
			return errors.New("candidate_publication_file_set")
		}
		if e := validateObject(item.Identity, 0, 0, v.Mode, "file", p.Root.Device, false); e != nil {
			return e
		}
	}
	dirs, e := removalDirectories(b.Manifest)
	if e != nil {
		return e
	}
	if len(p.Directories) > maxMembers || len(p.Directories) != len(dirs) {
		return errors.New("candidate_publication_directory_set")
	}
	for i, name := range dirs {
		item := p.Directories[i]
		if item.Path != name {
			return errors.New("candidate_publication_directory_set")
		}
		if e = validateObject(item.Identity, 0, 0, 0755, "directory", p.Root.Device, false); e != nil {
			return e
		}
	}
	return nil
}

// Pin every file while checking original names, bytes and all directory objects.
// Synchronization never recreates, repairs or changes ownership of an artifact.
func (c *ownedCustody) verifyCandidatePublication(p candidatePublication, b *VerifiedBundle, synchronize bool) (err error) {
	if e := validateCandidatePublication(p, b); e != nil {
		return e
	}
	if e := c.guard(); e != nil {
		return e
	}
	if p.InstallID != c.ownership.InstallID || p.Owner != c.owner {
		return errors.New("candidate_publication_owner")
	}
	if _, e := c.VerifyRelease(p.Release); e != nil {
		return e
	}
	dirs := map[string]ObjectIdentity{p.Release.Directory: p.Root}
	for _, d := range p.Directories {
		dirs[path.Join(p.Release.Directory, d.Path)] = d.Identity
	}
	parent, e := c.fs.Stat(c.paths.Releases)
	if e != nil {
		return e
	}
	if e = validateObject(parent, 0, 0, 0755, "directory", p.Root.Device, false); e != nil {
		return e
	}
	dirs[c.paths.Releases] = parent
	files := make([]*os.File, 0, len(p.Files))
	defer func() {
		for _, f := range files {
			err = errors.Join(err, uncertainOutcome(f.Close()))
		}
	}()
	members := candidateMembers(b)
	for i, item := range p.Files {
		f, id, e := c.fs.Open(path.Join(p.Release.Directory, item.Path))
		if e != nil {
			return e
		}
		files = append(files, f)
		if id != item.Identity {
			return errors.New("candidate_publication_file_replaced")
		}
		sum, e := hashFile(f, id.Size)
		if e != nil || sum != members[i].SHA256 {
			return errors.New("candidate_publication_bytes_changed")
		}
	}
	check := func() error {
		if e := c.guard(); e != nil {
			return e
		}
		for name, id := range dirs {
			now, e := c.fs.Stat(name)
			if e != nil || now != id {
				return errors.New("candidate_publication_directory_changed")
			}
		}
		for i, item := range p.Files {
			name := path.Join(p.Release.Directory, item.Path)
			now, e := c.fs.Stat(name)
			if e != nil || now != item.Identity {
				return errors.New("candidate_publication_file_replaced")
			}
			sum, e := hashFile(files[i], item.Identity.Size)
			if e != nil || sum != members[i].SHA256 {
				return errors.New("candidate_publication_bytes_changed")
			}
			now, e = c.fs.Stat(name)
			if e != nil || now != item.Identity {
				return errors.New("candidate_publication_file_replaced")
			}
		}
		return nil
	}
	if e = check(); e != nil {
		return e
	}
	if synchronize {
		for _, f := range files {
			if e = c.fs.SyncFile(f); e != nil {
				return uncertainOutcome(e)
			}
		}
		names := make([]string, 0, len(dirs))
		for name := range dirs {
			names = append(names, name)
		}
		sort.Slice(names, func(i, j int) bool {
			if len(names[i]) == len(names[j]) {
				return names[i] < names[j]
			}
			return len(names[i]) > len(names[j])
		})
		for _, name := range names {
			current, se := c.fs.Stat(name)
			if se != nil || current != dirs[name] {
				return uncertainOutcome(errors.New("candidate_publication_directory_changed"))
			}
			if e = c.fs.SyncDir(name); e != nil {
				return uncertainOutcome(e)
			}
		}
	}
	if _, e = c.VerifyRelease(p.Release); e != nil {
		return e
	}
	return check()
}

func (c *ownedCustody) publishCandidate(b *VerifiedBundle, r Release) error {
	var current Transaction
	e := readRecord(c, "transaction.json", &current)
	// The lower-level initial staging primitive has no upgrade reuse authority.
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if current.Operation != "upgrade" {
		return nil
	}
	tx, txraw, e := c.candidateScope(r)
	if e != nil {
		return e
	}
	root, e := c.fs.Stat(r.Directory)
	if e != nil {
		return e
	}
	p := candidatePublication{Format: "happy-candidate-publication-v1", InstallID: c.ownership.InstallID, Owner: c.owner, TransactionID: tx.ID, Release: releaseIdentity(r), ArchiveSHA256: b.ArchiveSHA256, Root: root, Files: []RemovalObject{}, Directories: []RemovalObject{}}
	for _, v := range candidateMembers(b) {
		id, e := c.fs.Stat(path.Join(r.Directory, v.Path))
		if e != nil {
			return e
		}
		p.Files = append(p.Files, RemovalObject{Path: v.Path, Identity: id})
	}
	dirs, e := removalDirectories(b.Manifest)
	if e != nil {
		return e
	}
	for _, name := range dirs {
		id, e := c.fs.Stat(path.Join(r.Directory, name))
		if e != nil {
			return e
		}
		p.Directories = append(p.Directories, RemovalObject{Path: name, Identity: id})
	}
	if e = c.verifyCandidatePublication(p, b, true); e != nil {
		return e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	if len(raw) > candidatePublicationLimit {
		return errors.New("candidate_publication_limit")
	}
	if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, "transaction.json"), txraw); e != nil {
		return e
	}
	target := path.Join(c.paths.Control, candidatePublicationName(p.Release, p.Root))
	// No overwrite, even when the full publication identity improbably collides.
	if e = atomicBytes(c.fs, target, raw, 0600, false); e != nil {
		return e
	}
	if e = establishPrivateDurability(c.fs, target, raw); e != nil {
		return e
	}
	if e = c.verifyCandidatePublication(p, b, false); e != nil {
		return e
	}
	_, after, e := c.candidateScope(r)
	if e != nil || !bytes.Equal(txraw, after) {
		return errors.New("candidate_publication_transaction_changed")
	}
	return verifyCandidateBundleSource(b)
}

func verifyCandidateBundleSource(b *VerifiedBundle) error {
	if e := b.ValidateIdentity(); e != nil {
		return e
	}
	sum, e := hashArchive(b.Archive, b.ArchiveSize)
	if e != nil || sum != b.ArchiveSHA256 {
		return errors.New("candidate_bundle_source_changed")
	}
	return b.ValidateIdentity()
}

func (c *ownedCustody) reuseCandidate(b *VerifiedBundle, r Release) (Release, error) {
	var zero Release
	tx, txraw, e := c.candidateScope(r)
	if e != nil {
		return zero, e
	}
	root, e := c.fs.Stat(r.Directory)
	if e != nil {
		return zero, e
	}
	name := candidatePublicationName(releaseIdentity(r), root)
	target := path.Join(c.paths.Control, name)
	raw, e := readBounded(c.fs, target, candidatePublicationLimit)
	if e != nil {
		return zero, e
	}
	var p candidatePublication
	if e = decodeClosed(raw, candidatePublicationLimit, &p); e != nil {
		return zero, e
	}
	if e = validateCandidatePublication(p, b); e != nil {
		return zero, e
	}
	if name != candidatePublicationName(p.Release, p.Root) || p.Root != root || p.TransactionID == tx.ID {
		return zero, errors.New("candidate_publication_locator_mismatch")
	}
	originalName := path.Join("transactions", p.TransactionID+".json")
	originalRaw, e := c.ReadRecord(originalName)
	if e != nil {
		return zero, e
	}
	var original Transaction
	if e = decodeClosed(originalRaw, transactionLimit, &original); e != nil {
		return zero, e
	}
	if e = validateTransaction(original, c.owner); e != nil {
		return zero, e
	}
	if original.ID != p.TransactionID || original.Operation != "upgrade" || original.Phase != "completed" || original.TerminalStatus != "aborted_before_candidate" || original.CandidateMayHaveRun || original.SelectedRelease != original.OldRelease || original.NewRelease != p.Release || original.OldRelease != tx.OldRelease || original.OldUnitSHA256 != tx.OldUnitSHA256 || original.NewUnitSHA256 != tx.NewUnitSHA256 || original.DesiredRunning || original.DesiredBoot || original.GateState != "selected" || original.StoppedInventorySHA256 == "" || len(original.Attempts) == 0 {
		return zero, errors.New("candidate_original_abort_required")
	}
	attempt := original.Attempts[len(original.Attempts)-1]
	if attempt.Action != RestoreOldSelection || attempt.Intent != "restore-old-selection" || attempt.ObservedOutcome != "aborted_before_candidate" {
		return zero, errors.New("candidate_original_restore_required")
	}
	if e = c.verifyCandidatePublication(p, b, true); e != nil {
		return zero, e
	}
	for _, record := range []struct {
		name string
		raw  []byte
	}{{target, raw}, {path.Join(c.paths.Control, originalName), originalRaw}, {path.Join(c.paths.Control, "transaction.json"), txraw}} {
		if e = establishPrivateDurability(c.fs, record.name, record.raw); e != nil {
			return zero, e
		}
	}
	if e = c.verifyCandidatePublication(p, b, false); e != nil {
		return zero, e
	}
	_, after, e := c.candidateScope(r)
	if e != nil || !bytes.Equal(txraw, after) {
		return zero, errors.New("candidate_reuse_transaction_changed")
	}
	again, e := readBounded(c.fs, target, candidatePublicationLimit)
	if e != nil || !bytes.Equal(raw, again) {
		return zero, errors.New("candidate_publication_changed")
	}
	again, e = c.ReadRecord(originalName)
	if e != nil || !bytes.Equal(originalRaw, again) {
		return zero, errors.New("candidate_original_changed")
	}
	if e = verifyCandidateBundleSource(b); e != nil {
		return zero, e
	}
	c.candidateBytes = 0
	for _, v := range b.Manifest.Files {
		c.candidateBytes += v.Size
	}
	return r, nil
}
