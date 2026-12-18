package native

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

func releaseIdentity(r Release) ReleaseIdentity {
	return ReleaseIdentity{r.ID, r.BinarySHA256, r.HelperSHA256, r.ManifestSHA256, r.Directory}
}
func manifestRelease(m Manifest, manifestHash string, dir string) Release {
	r := Release{ID: m.ReleaseID, ManifestSHA256: manifestHash, Directory: dir, Manifest: m}
	for _, f := range m.Files {
		switch f.Path {
		case "happy":
			r.BinarySHA256 = f.SHA256
		case "happy-native":
			r.HelperSHA256 = f.SHA256
		}
	}
	return r
}
func (c *ownedCustody) Stage(b *VerifiedBundle) (Release, error) {
	var zero Release
	if e := c.guard(); e != nil {
		return zero, e
	}
	if e := b.validateLifecycleIdentity(); e != nil {
		return zero, e
	}
	sum, e := hashArchive(b.Archive, b.ArchiveSize)
	if e != nil || sum != b.ArchiveSHA256 {
		return zero, errors.New("stage_source_rehash")
	}
	id, e := randomID()
	if e != nil {
		return zero, e
	}
	archiveName := path.Join(c.paths.Control, ".archive-"+id)
	archive, e := c.fs.Create(archiveName, 0600)
	if e != nil {
		return zero, e
	}
	h := sha256.New()
	n, ce := io.CopyBuffer(io.MultiWriter(archive, h), io.NewSectionReader(b.Archive, 0, b.ArchiveSize), make([]byte, copyBufferSize))
	se := c.fs.SyncFile(archive)
	cl := archive.Close()
	if e = errors.Join(ce, se, cl); e != nil {
		return zero, e
	}
	if n != b.ArchiveSize || hex.EncodeToString(h.Sum(nil)) != b.ArchiveSHA256 {
		return zero, errors.New("stage_copy_hash")
	}
	copied, s, e := c.fs.Open(archiveName)
	if e != nil {
		return zero, e
	}
	defer copied.Close()
	copiedHash, e := hashArchive(copied, s.Size)
	if e != nil || s.Size != b.ArchiveSize || copiedHash != b.ArchiveSHA256 {
		return zero, errors.New("stage_copy_rehash")
	}
	verified, e := VerifyBundle(copied, b.ArchiveSHA256)
	if e != nil {
		return zero, e
	}
	if e = verified.validateLifecycleIdentity(); e != nil {
		return zero, e
	}
	if verified.ManifestSHA256 != b.ManifestSHA256 {
		return zero, errors.New("stage_manifest_changed")
	}
	if e = b.ValidateIdentity(); e != nil {
		return zero, e
	}
	sum, e = hashArchive(b.Archive, b.ArchiveSize)
	if e != nil || sum != b.ArchiveSHA256 {
		return zero, errors.New("stage_source_changed")
	}
	r := manifestRelease(b.Manifest, b.ManifestSHA256, "")
	r.Directory = path.Join(c.paths.Releases, r.ID+"-"+r.BinarySHA256[:16])
	if _, e = c.fs.Stat(r.Directory); e == nil {
		reused, err := c.reuseCandidate(b, r)
		if err != nil {
			return zero, err
		}
		// Reuse has re-established the exact source/publication durability. Only
		// this call's successfully consumed private copy may now be removed.
		if err = c.fs.Remove(archiveName, false); err != nil {
			return zero, err
		}
		if err = c.fs.SyncDir(c.paths.Control); err != nil {
			return zero, fmt.Errorf("durability_uncertain: %w", err)
		}
		return reused, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	staged := path.Join(c.paths.Releases, ".stage-"+id)
	if e = c.fs.Mkdir(staged, 0755, Owner{}); e != nil {
		return zero, e
	}
	expected := map[string]FileRecord{}
	var payload int64
	for _, f := range b.Manifest.Files {
		expected[f.Path] = f
		payload += f.Size
	}
	expected["manifest.json"] = FileRecord{Path: "manifest.json", SHA256: b.ManifestSHA256, Mode: 0644, Size: -1}
	gz, e := gzip.NewReader(io.NewSectionReader(copied, 0, b.ArchiveSize))
	if e != nil {
		return zero, e
	}
	defer gz.Close()
	tr := tar.NewReader(&ustarReader{r: &boundedReader{r: gz, max: maxDecompressedBytes}})
	seen := map[string]bool{}
	dirs := map[string]bool{staged: true}
	for {
		header, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return zero, e
		}
		wanted, ok := expected[header.Name]
		if !ok || seen[header.Name] || !safePath(header.Name) || header.Mode != int64(wanted.Mode) || (wanted.Size >= 0 && wanted.Size != header.Size) {
			return zero, errors.New("stage_member_mismatch")
		}
		seen[header.Name] = true
		if e = mkdirParents(c.fs, staged, path.Dir(header.Name), 0755); e != nil {
			return zero, e
		}
		for d := path.Dir(header.Name); d != "."; d = path.Dir(d) {
			dirs[path.Join(staged, d)] = true
		}
		target := path.Join(staged, header.Name)
		f, e := c.fs.Create(target, wanted.Mode)
		if e != nil {
			return zero, e
		}
		h := sha256.New()
		n, ce := io.CopyBuffer(io.MultiWriter(f, h), tr, make([]byte, copyBufferSize))
		se := c.fs.SyncFile(f)
		cl := f.Close()
		if e = errors.Join(ce, se, cl); e != nil {
			return zero, e
		}
		if n != header.Size || hex.EncodeToString(h.Sum(nil)) != wanted.SHA256 {
			return zero, errors.New("stage_member_hash")
		}
		read, st, e := c.fs.Open(target)
		if e != nil {
			return zero, e
		}
		got, e := hashFile(read, st.Size)
		read.Close()
		if e != nil || got != wanted.SHA256 || st.Size != n {
			return zero, errors.New("stage_member_rehash")
		}
	}
	if len(seen) != len(expected) {
		return zero, errors.New("stage_members_missing")
	}
	ordered := []string{}
	for d := range dirs {
		ordered = append(ordered, d)
	}
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, d := range ordered {
		if e = c.fs.SyncDir(d); e != nil {
			return zero, e
		}
	}
	if e = c.guard(); e != nil {
		return zero, e
	}
	if e = c.fs.Rename(staged, r.Directory, false); e != nil {
		return zero, e
	}
	if e = c.fs.SyncDir(c.paths.Releases); e != nil {
		return zero, fmt.Errorf("durability_uncertain: %w", e)
	}
	if e = c.publishCandidate(b, r); e != nil {
		return zero, e
	}
	c.candidateBytes = payload
	// The immutable private copied archive is retained on failure; only remove the
	// exact successfully consumed file after release durability was established.
	if e = c.fs.Remove(archiveName, false); e != nil {
		return zero, e
	}
	if e = c.fs.SyncDir(c.paths.Control); e != nil {
		return zero, fmt.Errorf("durability_uncertain: %w", e)
	}
	return r, nil
}
func (c *ownedCustody) verifyReleaseIdentity(want ReleaseIdentity) (Release, error) {
	var zero Release
	if !validID(want.ID) || !hashPattern.MatchString(want.BinarySHA256) || !hashPattern.MatchString(want.HelperSHA256) || !hashPattern.MatchString(want.ManifestSHA256) || want.Directory != path.Join(c.paths.Releases, want.ID+"-"+want.BinarySHA256[:16]) {
		return zero, errors.New("release_identity_invalid")
	}
	raw, e := readBounded(c.fs, path.Join(want.Directory, "manifest.json"), maxManifestBytes)
	if e != nil {
		return zero, e
	}
	if digest(raw) != want.ManifestSHA256 {
		return zero, errors.New("release_manifest_digest")
	}
	m, e := parseManifest(raw)
	if e != nil {
		return zero, e
	}
	r := manifestRelease(m, digest(raw), want.Directory)
	if releaseIdentity(r) != want {
		return zero, errors.New("release_identity_mismatch")
	}
	expected := map[string]bool{"manifest.json": true}
	for _, v := range m.Files {
		f, s, e := c.fs.Open(path.Join(r.Directory, v.Path))
		if e != nil {
			return zero, e
		}
		h, e := hashFile(f, s.Size)
		f.Close()
		if e != nil || h != v.SHA256 || s.Size != v.Size || s.Mode != v.Mode || s.UID != 0 || s.GID != 0 || s.Links != 1 || s.Kind != "file" {
			return zero, errors.New("installed_release_changed")
		}
		expected[v.Path] = true
		for d := path.Dir(v.Path); d != "."; d = path.Dir(d) {
			expected[d] = true
		}
	}
	var walk func(string) error
	walk = func(rel string) error {
		names, e := c.fs.Names(path.Join(r.Directory, rel))
		if e != nil {
			return e
		}
		for _, n := range names {
			name := path.Join(rel, n)
			if !expected[name] {
				return errors.New("release_unknown_member")
			}
			s, e := c.fs.Stat(path.Join(r.Directory, name))
			if e != nil {
				return e
			}
			if s.Kind == "directory" {
				if e = walk(name); e != nil {
					return e
				}
			} else if s.Kind != "file" {
				return errors.New("release_special_member")
			}
		}
		return nil
	}
	if e = walk(""); e != nil {
		return zero, e
	}
	return r, nil
}
func (c *ownedCustody) unitMutation() error {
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
	if c.state != nil {
		return c.cold()
	}
	names, e := c.fs.Names(c.paths.Data)
	if e != nil || len(names) != 0 {
		return errors.New("state_lock_required")
	}
	return requireStopped(true, true, s)
}
func (c *ownedCustody) InstallUnit(raw []byte) error {
	if e := c.unitMutation(); e != nil {
		return e
	}
	if len(raw) == 0 || len(raw) > 64<<10 {
		return errors.New("unit_size")
	}
	txraw, e := c.ReadRecord("transaction.json")
	if e != nil {
		return e
	}
	var tx Transaction
	if e = decodeClosed(txraw, transactionLimit, &tx); e != nil {
		return e
	}
	sum := digest(raw)
	if sum != tx.NewUnitSHA256 && sum != tx.OldUnitSHA256 {
		return errors.New("unit_not_transaction_bound")
	}
	if tx.CandidateMayHaveRun && sum == tx.OldUnitSHA256 && tx.OldUnitSHA256 != tx.NewUnitSHA256 {
		return errors.New("old_selection_forbidden")
	}
	// Initial and retained installs are create-only. The unit can appear
	// after ReadUnit or even after this check, so publication itself must
	// refuse replacement. Only a receipt-checked upgrade (including its
	// pre-execution restore) may replace an existing owned unit.
	if tx.Operation == "install" {
		return atomicBytes(c.fs, c.paths.Unit, raw, 0644, false)
	}
	if tx.Operation != "upgrade" {
		return errors.New("unit_operation_invalid")
	}
	if _, e = c.fs.Stat(c.paths.Unit); e == nil {
		receipt, e := c.ReadRecord("receipt.json")
		if e != nil {
			return e
		}
		var r InstallationReceipt
		if e = decodeClosed(receipt, transactionLimit, &r); e != nil {
			return e
		}
		prior, e := readBounded(c.fs, c.paths.Unit, 64<<10)
		if e != nil {
			return e
		}
		if r.InstallID != c.ownership.InstallID || r.Owner != c.owner {
			return errors.New("unit_receipt_owner_mismatch")
		}
		if digest(prior) != r.UnitSHA256 {
			// An explicit pre-execution restore may encounter the transaction's
			// candidate unit after its rename but before receipt/reload completed.
			restore := tx.Operation == "upgrade" && !tx.CandidateMayHaveRun && tx.SelectedRelease == tx.OldRelease && len(tx.Attempts) > 0 && tx.Attempts[len(tx.Attempts)-1].Action == RestoreOldSelection && tx.Attempts[len(tx.Attempts)-1].Intent == "restore-old-selection"
			if !restore || digest(prior) != tx.NewUnitSHA256 || r.Release != tx.OldRelease || r.UnitSHA256 != tx.OldUnitSHA256 {
				return errors.New("unit_not_owned")
			}
		}
	} else {
		return e
	}
	return atomicBytes(c.fs, c.paths.Unit, raw, 0644, true)
}
func (c *ownedCustody) removalGuard() error {
	if c.state == nil {
		var tx Transaction
		if e := readRecord(c, "transaction.json", &tx); e != nil {
			return e
		}
		if e := c.VerifyUninitializedRemoval(tx); e != nil {
			return e
		}
	}
	if e := c.unitMutation(); e != nil {
		return e
	}
	raw, e := c.ReadRecord("activation.json")
	if e != nil {
		return e
	}
	var a Activation
	if e = decodeClosed(raw, 16<<10, &a); e != nil {
		return e
	}
	if a.State != "blocked" || a.InstallID != c.ownership.InstallID {
		return errors.New("blocked_gate_required")
	}
	return nil
}
func (c *ownedCustody) RemoveUnit(expected string) error {
	if e := c.removalGuard(); e != nil {
		return e
	}
	if !hashPattern.MatchString(expected) {
		return errors.New("unit_digest_required")
	}
	var tx Transaction
	if e := readRecord(c, "transaction.json", &tx); e != nil {
		return e
	}
	if !removalTransaction(tx) || tx.Owner != c.owner || tx.TerminalStatus != "" || selectedUnitHash(tx) != expected {
		return errors.New("unit_removal_transaction_required")
	}
	var r InstallationReceipt
	e := readRecord(c, "receipt.json", &r)
	if errors.Is(e, os.ErrNotExist) {
		if e = c.initialRemovalScope(tx); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if r.InstallID != c.ownership.InstallID || r.Owner != c.owner || r.Release != tx.SelectedRelease || r.UnitSHA256 != expected {
		return errors.New("unit_not_owned")
	}
	raw, e := readBounded(c.fs, c.paths.Unit, 64<<10)
	if errors.Is(e, os.ErrNotExist) {
		_, complete, re := c.VerifyRemoval(tx.SelectedRelease, tx.ID)
		if re != nil {
			return re
		}
		if !complete {
			return errors.New("absent_unit_without_completed_removal")
		}
		return c.fs.SyncDir(path.Dir(c.paths.Unit))
	}
	if e != nil {
		return e
	}
	if digest(raw) != expected {
		return errors.New("unit_changed")
	}
	if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, "transaction.json"), mustJSON(tx)); e != nil {
		return e
	}
	if e = c.fs.Remove(c.paths.Unit, false); e != nil {
		return e
	}
	return c.fs.SyncDir(path.Dir(c.paths.Unit))
}

const removalIntentLimit = 4 << 20

func removalIntentName(transactionID, manifestSHA256 string) string {
	return "removal-" + transactionID + "-" + manifestSHA256 + ".json"
}
func isRemovalIntentName(name string) bool {
	if !strings.HasPrefix(name, "removal-") || !strings.HasSuffix(name, ".json") {
		return false
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(name, "removal-"), ".json")
	split := len(middle) - 65
	return split > 0 && middle[split] == '-' && validID(middle[:split]) && hashPattern.MatchString(middle[split+1:])
}
func removalDirectories(m Manifest) ([]string, error) {
	set := map[string]bool{}
	for _, v := range m.Files {
		for d := path.Dir(v.Path); d != "."; d = path.Dir(d) {
			set[d] = true
			if len(set) > maxMembers {
				return nil, errors.New("removal_intent_directory_limit")
			}
		}
	}
	result := make([]string, 0, len(set))
	for d := range set {
		result = append(result, d)
	}
	sort.Strings(result)
	return result, nil
}
func validateRemovalIntent(in ReleaseRemovalIntent) (Manifest, error) {
	var zero Manifest
	if in.Format != "happy-release-removal-v1" || !validID(in.InstallID) || !validID(in.TransactionID) || !validID(in.Release.ID) || !hashPattern.MatchString(in.Release.BinarySHA256) || !hashPattern.MatchString(in.Release.HelperSHA256) || !hashPattern.MatchString(in.Release.ManifestSHA256) {
		return zero, errors.New("invalid_removal_intent")
	}
	if in.Release.Directory != path.Join(ProductionPaths().Releases, in.Release.ID+"-"+in.Release.BinarySHA256[:16]) {
		return zero, errors.New("invalid_removal_directory")
	}
	raw := []byte(in.ManifestJSON)
	m, e := parseManifest(raw)
	if e != nil {
		return zero, e
	}
	if releaseIdentity(manifestRelease(m, digest(raw), in.Release.Directory)) != in.Release {
		return zero, errors.New("removal_manifest_identity")
	}
	if e = validateObject(in.Root, 0, 0, 0755, "directory", in.Root.Device, false); e != nil {
		return zero, e
	}
	if e = validateObject(in.ManifestIdentity, 0, 0, 0644, "file", in.Root.Device, false); e != nil || in.ManifestIdentity.Size != int64(len(raw)) {
		return zero, errors.New("removal_manifest_object")
	}
	if len(in.Files) != len(m.Files) {
		return zero, errors.New("removal_file_set")
	}
	for i, v := range m.Files {
		o := in.Files[i]
		if o.Path != v.Path || o.Identity.Size != v.Size {
			return zero, errors.New("removal_file_set")
		}
		if e = validateObject(o.Identity, 0, 0, v.Mode, "file", in.Root.Device, false); e != nil {
			return zero, e
		}
	}
	dirs, e := removalDirectories(m)
	if e != nil {
		return zero, e
	}
	if len(dirs) != len(in.Directories) {
		return zero, errors.New("removal_directory_set")
	}
	for i, name := range dirs {
		d := in.Directories[i]
		if d.Path != name {
			return zero, errors.New("removal_directory_set")
		}
		if e = validateObject(d.Identity, 0, 0, 0755, "directory", in.Root.Device, false); e != nil {
			return zero, e
		}
	}
	return m, nil
}
func verifyRemovalFile(fs fsAccess, name string, expected ObjectIdentity, hash string) error {
	f, s, e := fs.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	if s != expected {
		return errors.New("removal_file_replaced")
	}
	got, e := hashFile(f, s.Size)
	if e != nil || got != hash {
		return errors.New("removal_file_changed")
	}
	named, e := fs.Stat(name)
	if e != nil || named != s {
		return errors.New("removal_file_replaced")
	}
	return nil
}
func (c *ownedCustody) newRemovalIntent(r Release, transactionID string) (ReleaseRemovalIntent, error) {
	var zero ReleaseRemovalIntent
	verified, e := c.verifyReleaseIdentity(releaseIdentity(r))
	if e != nil {
		return zero, e
	}
	root, e := c.fs.Stat(r.Directory)
	if e != nil {
		return zero, e
	}
	raw, e := readBounded(c.fs, path.Join(r.Directory, "manifest.json"), maxManifestBytes)
	if e != nil {
		return zero, e
	}
	manifestIdentity, e := c.fs.Stat(path.Join(r.Directory, "manifest.json"))
	if e != nil {
		return zero, e
	}
	in := ReleaseRemovalIntent{Format: "happy-release-removal-v1", InstallID: c.ownership.InstallID, TransactionID: transactionID, Release: releaseIdentity(verified), Root: root, ManifestJSON: string(raw), ManifestIdentity: manifestIdentity, Files: []RemovalObject{}, Directories: []RemovalObject{}}
	for _, v := range verified.Manifest.Files {
		identity, e := c.fs.Stat(path.Join(r.Directory, v.Path))
		if e != nil {
			return zero, e
		}
		in.Files = append(in.Files, RemovalObject{Path: v.Path, Identity: identity})
	}
	dirs, e := removalDirectories(verified.Manifest)
	if e != nil {
		return zero, e
	}
	for _, name := range dirs {
		identity, e := c.fs.Stat(path.Join(r.Directory, name))
		if e != nil {
			return zero, e
		}
		in.Directories = append(in.Directories, RemovalObject{Path: name, Identity: identity})
	}
	if _, e = validateRemovalIntent(in); e != nil {
		return zero, e
	}
	if e = c.verifyRemovalRemainder(in, false); e != nil {
		return zero, e
	}
	return in, nil
}

// With a durable exact intent only, missing members mean already removed.
// Every remaining object is verified before any further unlink, including the
// root/descendant inodes; neither an unknown member nor an identical replacement
// receives deletion authority from its name or content alone.
func (c *ownedCustody) verifyRemovalRemainder(in ReleaseRemovalIntent, allowMissing bool) error {
	m, e := validateRemovalIntent(in)
	if e != nil {
		return e
	}
	root, e := c.fs.Stat(in.Release.Directory)
	if errors.Is(e, os.ErrNotExist) && allowMissing {
		return nil
	}
	if e != nil {
		return e
	}
	if !sameObject(root, in.Root) {
		return errors.New("removal_root_replaced")
	}
	expected := map[string]ObjectIdentity{"manifest.json": in.ManifestIdentity}
	hashes := map[string]string{"manifest.json": in.Release.ManifestSHA256}
	for i, v := range in.Files {
		expected[v.Path] = v.Identity
		hashes[v.Path] = m.Files[i].SHA256
	}
	for _, v := range in.Directories {
		expected[v.Path] = v.Identity
	}
	seen := 0
	var walk func(string) error
	walk = func(rel string) error {
		names, e := c.fs.Names(path.Join(in.Release.Directory, rel))
		if e != nil {
			return e
		}
		for _, name := range names {
			relative := path.Join(rel, name)
			want, ok := expected[relative]
			if !ok {
				return errors.New("removal_unknown_member")
			}
			seen++
			target := path.Join(in.Release.Directory, relative)
			actual, e := c.fs.Stat(target)
			if e != nil {
				return e
			}
			if want.Kind == "directory" {
				if !sameObject(actual, want) {
					return errors.New("removal_directory_replaced")
				}
				if e = walk(relative); e != nil {
					return e
				}
			} else {
				if e = verifyRemovalFile(c.fs, target, want, hashes[relative]); e != nil {
					return e
				}
			}
		}
		return nil
	}
	if e = walk(""); e != nil {
		return e
	}
	if !allowMissing && seen != len(expected) {
		return errors.New("removal_original_incomplete")
	}
	return nil
}
func (c *ownedCustody) removeIntentObject(in ReleaseRemovalIntent, v RemovalObject, hash string) error {
	target := path.Join(in.Release.Directory, v.Path)
	s, e := c.fs.Stat(target)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if v.Identity.Kind == "directory" {
		if !sameObject(s, v.Identity) {
			return errors.New("removal_directory_replaced")
		}
	} else if e = verifyRemovalFile(c.fs, target, v.Identity, hash); e != nil {
		return e
	}
	if e = c.fs.Remove(target, v.Identity.Kind == "directory"); e != nil {
		return e
	}
	if e = c.fs.SyncDir(path.Dir(target)); e != nil {
		return fmt.Errorf("durability_uncertain: %w", e)
	}
	return nil
}
func (c *ownedCustody) RemoveRelease(r Release, transactionID string) error {
	if e := c.removalGuard(); e != nil {
		return e
	}
	if !validID(transactionID) {
		return errors.New("removal_transaction_required")
	}
	var tx Transaction
	if e := readRecord(c, "transaction.json", &tx); e != nil {
		return e
	}
	if !removalTransaction(tx) || tx.ID != transactionID || tx.Owner != c.owner || tx.SelectedRelease != releaseIdentity(r) || tx.TerminalStatus != "" {
		return errors.New("removal_transaction_mismatch")
	}
	txraw := mustJSON(tx)
	var installed InstallationReceipt
	e := readRecord(c, "receipt.json", &installed)
	if errors.Is(e, os.ErrNotExist) {
		if e = c.initialRemovalScope(tx); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if installed.InstallID != c.ownership.InstallID || installed.Owner != c.owner || installed.Release != releaseIdentity(r) {
		return errors.New("release_not_owned")
	}
	name := removalIntentName(transactionID, r.ManifestSHA256)
	if !isRemovalIntentName(name) {
		return errors.New("removal_identity_invalid")
	}
	raw, e := c.ReadRecord(name)
	createIntent := false
	var in ReleaseRemovalIntent
	if errors.Is(e, os.ErrNotExist) {
		in, e = c.newRemovalIntent(r, transactionID)
		if e != nil {
			return e
		}
		raw, e = json.Marshal(in)
		if e != nil {
			return e
		}
		if e = validateRecord(name, raw); e != nil {
			return e
		}
		createIntent = true
	} else if e != nil {
		return e
	} else if e = decodeClosed(raw, removalIntentLimit, &in); e != nil {
		return e
	}
	if in.InstallID != c.ownership.InstallID || in.TransactionID != transactionID || in.Release != tx.SelectedRelease {
		return errors.New("removal_intent_mismatch")
	}
	if e = c.verifyRemovalRemainder(in, !createIntent); e != nil {
		return e
	}
	// Unknown/replaced content is rejected before even syncing authorization.
	if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, "transaction.json"), txraw); e != nil {
		return e
	}
	if createIntent {
		if e = atomicBytes(c.fs, path.Join(c.paths.Control, name), raw, 0600, false); e != nil {
			return e
		}
	}
	if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, name), raw); e != nil {
		return e
	}
	if e = c.verifyRemovalRemainder(in, true); e != nil {
		return e
	}
	m, e := validateRemovalIntent(in)
	if e != nil {
		return e
	}
	for i, v := range in.Files {
		if e = c.removeIntentObject(in, v, m.Files[i].SHA256); e != nil {
			return e
		}
	}
	if e = c.removeIntentObject(in, RemovalObject{Path: "manifest.json", Identity: in.ManifestIdentity}, in.Release.ManifestSHA256); e != nil {
		return e
	}
	dirs := append([]RemovalObject{}, in.Directories...)
	sort.Slice(dirs, func(i, j int) bool {
		if len(dirs[i].Path) != len(dirs[j].Path) {
			return len(dirs[i].Path) > len(dirs[j].Path)
		}
		return dirs[i].Path < dirs[j].Path
	})
	for _, d := range dirs {
		if e = c.removeIntentObject(in, d, ""); e != nil {
			return e
		}
	}
	root, e := c.fs.Stat(r.Directory)
	if e == nil {
		if !sameObject(root, in.Root) {
			return errors.New("removal_root_replaced")
		}
		if e = c.fs.Remove(r.Directory, true); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e = c.fs.SyncDir(c.paths.Releases); e != nil {
		return fmt.Errorf("durability_uncertain: %w", e)
	}
	return nil
}
