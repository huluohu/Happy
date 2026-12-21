package native

import (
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
	"unicode/utf8"
)

const maxBackupBytes int64 = 16 << 30
const maxBackupEntries uint64 = 100000
const maxBackupDepth = 32
const copyBufferSize = 1 << 20

func backupBudget(bytes int64, entries uint64, depth int, candidate int64, available uint64) error {
	if bytes < 0 || bytes > maxBackupBytes || entries > maxBackupEntries || depth > maxBackupDepth || depth < 0 || candidate < 0 || candidate > maxDecompressedBytes || uint64(bytes)+uint64(candidate)+(64<<20) > available {
		return errors.New("backup_limit_or_space")
	}
	return nil
}
func requireStopped(operationLocked, stateLocked bool, s HostSnapshot) error {
	if !operationLocked || !stateLocked || !s.StoppedVerified || !s.CgroupEmpty || !s.ProductProcessAbsent || s.Unit.ActiveState != "inactive" || s.Unit.SubState != "dead" || s.Unit.MainPID != 0 || s.Unit.Job != "" {
		return errors.New("complete_stopped_custody_required")
	}
	return nil
}
func hashFile(f *os.File, size int64) (string, error) {
	if size < 0 {
		return "", errors.New("negative_file_size")
	}
	h := sha256.New()
	n, e := io.CopyBuffer(h, io.NewSectionReader(f, 0, size), make([]byte, copyBufferSize))
	if e != nil || n != size {
		return "", errors.New("file_hash_incomplete")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func inventory(fs fsAccess, root string, owner Owner) (TreeInventory, error) {
	return inventoryWithPrivateOwnerTransfer(fs, root, owner, false)
}

func inventoryWithPrivateOwnerTransfer(fs fsAccess, root string, owner Owner, allowRoot bool) (TreeInventory, error) {
	out := TreeInventory{Entries: []TreeEntry{}}
	base, e := fs.Stat(root)
	if e != nil {
		return out, e
	}
	var walk func(string, int) error
	walk = func(rel string, depth int) error {
		if depth > maxBackupDepth {
			return errors.New("backup_depth_limit")
		}
		name := root
		if rel != "" {
			name = path.Join(root, rel)
		}
		s, e := fs.Stat(name)
		if e != nil {
			return e
		}
		mode := uint32(0600)
		if s.Kind == "directory" {
			mode = 0700
		}
		expect := owner
		if allowRoot && s.UID == 0 && s.GID == 0 {
			expect = Owner{}
		}
		if e = validateObject(s, expect.UID, expect.GID, mode, s.Kind, base.Device, false); e != nil {
			return e
		}
		if s.Kind != "directory" && s.Kind != "file" {
			return errors.New("backup_special_file")
		}
		entry := TreeEntry{Name: rel, Kind: s.Kind, Mode: s.Mode, UID: s.UID, GID: s.GID, Device: s.Device, Inode: s.Inode, Size: s.Size}
		if s.Kind == "file" {
			if s.Size > maxBackupBytes-out.Bytes {
				return errors.New("backup_byte_limit")
			}
			f, opened, e := fs.Open(name)
			if e != nil {
				return e
			}
			if opened != s {
				f.Close()
				return errors.New("inventory_descriptor_swap")
			}
			entry.SHA256, e = hashFile(f, s.Size)
			f.Close()
			if e != nil {
				return e
			}
			out.Bytes += s.Size
		}
		out.Entries = append(out.Entries, entry)
		out.EntryCount++
		if e = backupBudget(out.Bytes, out.EntryCount, depth, 0, ^uint64(0)); e != nil {
			return e
		}
		if s.Kind == "directory" {
			names, e := fs.Names(name)
			if e != nil {
				return e
			}
			sort.Strings(names)
			for _, child := range names {
				// JSON would silently replace invalid UTF-8 and name different backup bytes.
				if !utf8.ValidString(child) || child == "" || child == "." || child == ".." || strings.Contains(child, "/") || strings.ContainsRune(child, '\\') || strings.ContainsRune(child, 0) {
					return errors.New("unsafe_data_name")
				}
				next := child
				if rel != "" {
					next = rel + "/" + child
				}
				if e = walk(next, depth+1); e != nil {
					return e
				}
			}
		}
		after, e := fs.Stat(name)
		if e != nil || after != s {
			return errors.New("inventory_source_changed")
		}
		return nil
	}
	if e = walk("", 0); e != nil {
		return TreeInventory{}, e
	}
	h := sha256.New()
	if e = writeEntries(h, out.Entries); e != nil {
		return TreeInventory{}, e
	}
	out.SHA256 = hex.EncodeToString(h.Sum(nil))
	return out, nil
}
func (c *ownedCustody) InventoryData() (TreeInventory, error) {
	if e := c.cold(); e != nil {
		return TreeInventory{}, e
	}
	return inventory(c.fs, c.paths.Data, c.owner)
}
func sameInventory(a, b TreeInventory) bool {
	if a.SHA256 != b.SHA256 || a.Bytes != b.Bytes || a.EntryCount != b.EntryCount || len(a.Entries) != len(b.Entries) {
		return false
	}
	for i := range a.Entries {
		if a.Entries[i] != b.Entries[i] {
			return false
		}
	}
	return true
}

// Each encoded entry is at most one bounded filesystem path, not a full-tree
// allocation. The deterministic array encoding is also the inventory digest.
func writeEntries(w io.Writer, entries []TreeEntry) error {
	if _, e := io.WriteString(w, "["); e != nil {
		return e
	}
	for i, v := range entries {
		if i > 0 {
			if _, e := io.WriteString(w, ","); e != nil {
				return e
			}
		}
		raw, e := json.Marshal(v)
		if e != nil {
			return e
		}
		if _, e = w.Write(raw); e != nil {
			return e
		}
	}
	_, e := io.WriteString(w, "]")
	return e
}
func writeInventory(w io.Writer, inv TreeInventory) error {
	if _, e := fmt.Fprintf(w, `{"inventorySHA256":%q,"bytes":%d,"entryCount":%d,"entries":`, inv.SHA256, inv.Bytes, inv.EntryCount); e != nil {
		return e
	}
	if e := writeEntries(w, inv.Entries); e != nil {
		return e
	}
	_, e := io.WriteString(w, "}")
	return e
}
func persistInventory(fs fsAccess, target string, inv TreeInventory) error {
	f, e := fs.Create(target, 0600)
	if e != nil {
		return e
	}
	h := sha256.New()
	writeErr := writeInventory(io.MultiWriter(f, h), inv)
	syncErr := fs.SyncFile(f)
	closeErr := f.Close()
	if e = errors.Join(writeErr, syncErr, closeErr); e != nil {
		return e
	}
	read, s, e := fs.Open(target)
	if e != nil {
		return e
	}
	got, e := hashFile(read, s.Size)
	read.Close()
	if e != nil || got != hex.EncodeToString(h.Sum(nil)) {
		return errors.New("inventory_copy_rehash")
	}
	return fs.SyncDir(path.Dir(target))
}

func copyVerified(fs fsAccess, source, target string, size int64, want string, mode uint32) error {
	f, initial, e := fs.Open(source)
	if e != nil {
		return e
	}
	defer f.Close()
	if initial.Kind != "file" || initial.Links != 1 || initial.Size != size {
		return errors.New("copy_source_identity")
	}
	out, e := fs.Create(target, mode)
	if e != nil {
		return e
	}
	h := sha256.New()
	n, ce := io.CopyBuffer(io.MultiWriter(filesystemWriter{fs, out}, h), io.NewSectionReader(f, 0, size), make([]byte, copyBufferSize))
	se := fs.SyncFile(out)
	cl := out.Close()
	if e = errors.Join(ce, se, cl); e != nil {
		return e
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("copy_hash_mismatch")
	}
	copied, cs, e := fs.Open(target)
	if e != nil {
		return e
	}
	got, e := hashFile(copied, cs.Size)
	copied.Close()
	if e != nil || cs.Size != size || got != want {
		return errors.New("backup_rehash_failed")
	}
	after, e := fs.Stat(source)
	if e != nil || after != initial {
		return errors.New("backup_source_changed")
	}
	return nil
}
func (c *ownedCustody) Backup(id string, want TreeInventory) (BackupReceipt, error) {
	return c.copyBackup(id, want, false)
}

func (c *ownedCustody) copyBackup(id string, want TreeInventory, appOnly bool) (_ BackupReceipt, err error) {
	var zero BackupReceipt
	if !validID(id) {
		return zero, errors.New("invalid_backup_id")
	}
	if e := c.cold(); e != nil {
		return zero, e
	}
	before, e := inventory(c.fs, c.paths.Data, c.owner)
	if e != nil {
		return zero, e
	}
	if !sameInventory(before, want) {
		return zero, errors.New("stopped_inventory_mismatch")
	}
	receiptRaw, e := c.ReadRecord("receipt.json")
	if e != nil {
		return zero, e
	}
	var installed InstallationReceipt
	if e = decodeClosed(receiptRaw, transactionLimit, &installed); e != nil {
		return zero, e
	}
	if installed.InstallID != c.ownership.InstallID || installed.Owner != c.owner {
		return zero, errors.New("backup_owner_mismatch")
	}
	release, e := c.verifyReleaseIdentity(installed.Release)
	if e != nil {
		return zero, e
	}
	unit, e := readBounded(c.fs, c.paths.Unit, 64<<10)
	if e != nil || digest(unit) != installed.UnitSHA256 {
		return zero, errors.New("backup_unit_mismatch")
	}
	ownership, e := c.ReadRecord("ownership.json")
	if e != nil {
		return zero, e
	}
	extra := int64(len(receiptRaw) + len(unit) + len(ownership))
	for _, f := range release.Manifest.Files {
		extra += f.Size
	}
	manifestRaw, e := readBounded(c.fs, path.Join(release.Directory, "manifest.json"), maxManifestBytes)
	if e != nil {
		return zero, e
	}
	extra += int64(len(manifestRaw))

	releaseDirs := map[string]bool{}
	for _, v := range release.Manifest.Files {
		for d := path.Dir(v.Path); d != "."; d = path.Dir(d) {
			releaseDirs[d] = true
		}
	}
	totalEntries := before.EntryCount + uint64(len(release.Manifest.Files)+len(releaseDirs)) + 9
	counter := &byteCounter{}
	if e = writeInventory(counter, before); e != nil {
		return zero, e
	}
	baseBytes := before.Bytes + extra + counter.n
	result := BackupReceipt{ID: id, InventorySHA256: before.SHA256, Bytes: baseBytes, EntryCount: totalEntries, MetadataSHA256: digest(append(append(append(append([]byte{}, receiptRaw...), unit...), manifestRaw...), ownership...))}
	encodeReceipt := func() ([]byte, error) {
		if appOnly {
			return json.Marshal(appBackupEnvelope{Scope: appBackupReceiptScope, Content: result})
		}
		return json.Marshal(result)
	}
	var resultRaw []byte
	for i := 0; i < 4; i++ {
		resultRaw, e = encodeReceipt()
		if e != nil {
			return zero, e
		}
		size := baseBytes + int64(len(resultRaw))
		if size == result.Bytes {
			break
		}
		result.Bytes = size
	}
	resultRaw, e = encodeReceipt()
	if e != nil || result.Bytes != baseBytes+int64(len(resultRaw)) {
		return zero, errors.New("backup_receipt_size")
	}
	available, e := c.fs.Available(c.paths.Control)
	if e != nil {
		return zero, e
	}
	if e = backupBudget(result.Bytes, result.EntryCount, maxBackupDepth, c.candidateBytes, available); e != nil {
		return zero, e
	}
	dir := path.Join(c.paths.Control, "backups", id)
	if e = c.fs.Mkdir(dir, 0700, Owner{}); e != nil {
		return zero, e
	}
	// From here an incomplete backup directory can remain on disk.
	defer func() { err = changesApplied(err) }()
	if e = c.fs.SyncDir(path.Dir(dir)); e != nil {
		return zero, e
	}
	for _, sub := range []string{"data", "release", "metadata"} {
		if e = c.fs.Mkdir(path.Join(dir, sub), 0700, Owner{}); e != nil {
			return zero, e
		}
	}
	dirs := []string{path.Join(dir, "data"), path.Join(dir, "release"), path.Join(dir, "metadata"), dir}
	for _, entry := range before.Entries {
		if entry.Name == "" {
			continue
		}
		target := path.Join(dir, "data", entry.Name)
		if entry.Kind == "directory" {
			e = c.fs.Mkdir(target, 0700, Owner{})
			dirs = append(dirs, target)
		} else {
			e = copyVerified(c.fs, path.Join(c.paths.Data, entry.Name), target, entry.Size, entry.SHA256, 0600)
		}
		if e != nil {
			return zero, e
		}
	}
	// Backups retain the complete selected release, not only its executable.
	for _, f := range release.Manifest.Files {
		target := path.Join(dir, "release", f.Path)
		if e = mkdirParents(c.fs, path.Join(dir, "release"), path.Dir(f.Path), 0700); e != nil {
			return zero, e
		}
		if e = copyVerified(c.fs, path.Join(release.Directory, f.Path), target, f.Size, f.SHA256, 0600); e != nil {
			return zero, e
		}
		for d := path.Dir(f.Path); d != "."; d = path.Dir(d) {
			dirs = append(dirs, path.Join(dir, "release", d))
		}
	}
	for _, m := range []struct {
		name string
		raw  []byte
	}{{"manifest.json", manifestRaw}, {"happy.service", unit}, {"receipt.json", receiptRaw}, {"ownership.json", ownership}} {
		if e = atomicBytes(c.fs, path.Join(dir, "metadata", m.name), m.raw, 0600, false); e != nil {
			return zero, e
		}
		copied, e := readBounded(c.fs, path.Join(dir, "metadata", m.name), int64(len(m.raw)))
		if e != nil || digest(copied) != digest(m.raw) {
			return zero, errors.New("backup_metadata_rehash")
		}
	}
	if e = persistInventory(c.fs, path.Join(dir, "inventory.json"), before); e != nil {
		return zero, e
	}
	after, e := inventory(c.fs, c.paths.Data, c.owner)
	if e != nil || !sameInventory(before, after) {
		return zero, errors.New("backup_source_changed")
	}
	if e = c.cold(); e != nil {
		return zero, e
	}
	// Verify every copied data file a second time after all copying; identities
	// differ intentionally because backup files are new root-private inodes.
	for _, v := range before.Entries {
		if v.Kind != "file" {
			continue
		}
		f, s, e := c.fs.Open(path.Join(dir, "data", v.Name))
		if e != nil {
			return zero, e
		}
		h, e := hashFile(f, s.Size)
		f.Close()
		if e != nil || s.Size != v.Size || h != v.SHA256 {
			return zero, errors.New("backup_final_verify")
		}
	}
	for _, v := range release.Manifest.Files {
		f, s, e := c.fs.Open(path.Join(dir, "release", v.Path))
		if e != nil {
			return zero, e
		}
		h, e := hashFile(f, s.Size)
		f.Close()
		if e != nil || h != v.SHA256 || s.Size != v.Size {
			return zero, errors.New("backup_release_rehash")
		}
	}
	if _, e = c.verifyReleaseIdentity(installed.Release); e != nil {
		return zero, e
	}
	for _, v := range []struct {
		name string
		raw  []byte
	}{{c.paths.Unit, unit}, {path.Join(c.paths.Control, "receipt.json"), receiptRaw}, {path.Join(c.paths.Control, "ownership.json"), ownership}} {
		got, e := readBounded(c.fs, v.name, int64(len(v.raw)))
		if e != nil || digest(got) != digest(v.raw) {
			return zero, errors.New("backup_metadata_source_changed")
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if e = c.fs.SyncDir(d); e != nil {
			return zero, e
		}
	}
	if e = atomicBytes(c.fs, path.Join(dir, "verified.json"), resultRaw, 0600, false); e != nil {
		return zero, e
	}
	return result, nil
}
func mkdirParents(fs fsAccess, root, relative string, mode uint32) error {
	if relative == "." || relative == "" {
		return nil
	}
	if !safePath(relative) {
		return errors.New("unsafe_parent")
	}
	current := root
	for _, part := range strings.Split(relative, "/") {
		current = path.Join(current, part)
		s, e := fs.Stat(current)
		if errors.Is(e, os.ErrNotExist) {
			if e = fs.Mkdir(current, mode, Owner{}); e != nil {
				return e
			}
			if e = fs.SyncDir(path.Dir(current)); e != nil {
				return e
			}
		} else if e != nil {
			return e
		} else if s.Kind != "directory" || s.UID != 0 || s.GID != 0 || s.Mode != mode {
			return errors.New("unsafe_existing_parent")
		}
	}
	return nil
}

// Counting uses the same streaming encoder without retaining metadata bytes.
type byteCounter struct{ n int64 }

func (c *byteCounter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// Keep destination writes behind the same filesystem boundary as creation and
// synchronization, including short writes and errors after partial copying.
type filesystemWriter struct {
	fs   fsAccess
	file *os.File
}

func (w filesystemWriter) Write(p []byte) (int, error) { return w.fs.Write(w.file, p) }
