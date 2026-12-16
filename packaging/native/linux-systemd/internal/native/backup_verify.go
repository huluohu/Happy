package native

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
)

// Recheck the cold backup without restoring or changing any product object.
func (c *ownedCustody) VerifyBackup(w BackupReceipt, inv TreeInventory) error {
	return c.verifyBackup(w, inv, nil)
}

func (c *ownedCustody) verifyBackup(w BackupReceipt, inv TreeInventory, app *InstallationReceipt) error {
	if e := c.cold(); e != nil {
		return e
	}
	var got BackupReceipt
	if app == nil {
		if e := readRecord(c, path.Join("backups", w.ID, "verified.json"), &got); e != nil {
			return e
		}
	} else {
		envelope, _, e := c.readAppBackupEnvelope(w.ID)
		if e != nil {
			return e
		}
		got = envelope.Content
	}
	if got != w || w.InventorySHA256 != inv.SHA256 {
		return errors.New("backup_receipt_mismatch")
	}
	dir := path.Join(c.paths.Control, "backups", w.ID)
	root, err := c.fs.Stat(dir)
	if err != nil || validateObject(root, 0, 0, 0700, "directory", root.Device, false) != nil {
		return errors.New("backup_root_changed")
	}
	observed := map[string]ObjectIdentity{}
	h := sha256.New()
	count := &byteCounter{}
	if e := writeInventory(h, inv); e != nil {
		return e
	}
	if e := writeInventory(count, inv); e != nil {
		return e
	}
	check := func(name string, size int64, sum string) error {
		f, s, e := c.fs.Open(name)
		if e != nil {
			return e
		}
		defer f.Close()
		if e = validateObject(s, 0, 0, 0600, "file", root.Device, false); e != nil {
			return e
		}
		if s.Size != size {
			return errors.New("backup_member_changed")
		}
		actual, e := hashFile(f, size)
		after, statErr := c.fs.Stat(name)
		if e != nil || actual != sum || statErr != nil || after != s {
			return errors.New("backup_member_changed")
		}
		observed[name] = s
		return nil
	}
	if e := check(path.Join(dir, "inventory.json"), count.n, hex.EncodeToString(h.Sum(nil))); e != nil {
		return e
	}
	expected := map[string]string{"": "directory", "data": "directory", "release": "directory", "metadata": "directory", "verified.json": "file", "inventory.json": "file"}
	for _, v := range inv.Entries {
		n := path.Join("data", v.Name)
		expected[n] = v.Kind
		if v.Kind == "file" {
			if e := check(path.Join(dir, n), v.Size, v.SHA256); e != nil {
				return e
			}
		}
	}
	metadata := []string{"receipt.json", "happy.service", "manifest.json", "ownership.json"}
	raw := map[string][]byte{}
	for _, name := range metadata {
		b, e := readBounded(c.fs, path.Join(dir, "metadata", name), maxManifestBytes)
		if e != nil {
			return e
		}
		raw[name] = b
		if e = check(path.Join(dir, "metadata", name), int64(len(b)), digest(b)); e != nil {
			return e
		}
		expected[path.Join("metadata", name)] = "file"
	}
	joined := append(append(append(append([]byte{}, raw["receipt.json"]...), raw["happy.service"]...), raw["manifest.json"]...), raw["ownership.json"]...)
	if digest(joined) != w.MetadataSHA256 {
		return errors.New("backup_metadata_changed")
	}
	var installed InstallationReceipt
	var own OwnershipRecord
	if e := decodeClosed(raw["receipt.json"], transactionLimit, &installed); e != nil {
		return e
	}
	if e := decodeClosed(raw["ownership.json"], ownershipLimit, &own); e != nil {
		return e
	}
	var release ReleaseIdentity
	var unitSHA256 string
	if app == nil {
		var tx Transaction
		if e := readRecord(c, "transaction.json", &tx); e != nil {
			return e
		}
		release, unitSHA256 = tx.OldRelease, tx.OldUnitSHA256
	} else {
		// The standalone copy has no upgrade transaction. Bind to the
		// established receipt observed by the caller while holding custody.
		if installed != *app {
			return errors.New("backup_provenance_mismatch")
		}
		release, unitSHA256 = app.Release, app.UnitSHA256
	}
	if installed.InstallID != c.ownership.InstallID || installed.Owner != c.owner || installed.Release != release || own.InstallID != installed.InstallID || own.Owner != c.owner || digest(raw["happy.service"]) != unitSHA256 || digest(raw["manifest.json"]) != release.ManifestSHA256 {
		return errors.New("backup_provenance_mismatch")
	}
	m, e := parseManifest(raw["manifest.json"])
	if e != nil {
		return e
	}
	for _, v := range m.Files {
		n := path.Join("release", v.Path)
		expected[n] = "file"
		if e = check(path.Join(dir, n), v.Size, v.SHA256); e != nil {
			return e
		}
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			expected[d] = "directory"
		}
	}
	seen := map[string]bool{}
	var bytes int64
	var walk func(string, int) error
	walk = func(rel string, depth int) error {
		if depth > maxBackupDepth+2 {
			return errors.New("backup_depth_limit")
		}
		seen[rel] = true
		s, e := c.fs.Stat(path.Join(dir, rel))
		if e != nil {
			return e
		}
		if e = validateObject(s, 0, 0, 0700, "directory", root.Device, false); e != nil {
			return e
		}
		names, e := c.fs.Names(path.Join(dir, rel))
		if e != nil {
			return e
		}
		for _, n := range names {
			next := path.Join(rel, n)
			seen[next] = true
			if expected[next] == "" {
				return errors.New("backup_unknown_member")
			}
			s, e := c.fs.Stat(path.Join(dir, next))
			if e != nil {
				return e
			}
			mode := uint32(0600)
			if expected[next] == "directory" {
				mode = 0700
			}
			if e = validateObject(s, 0, 0, mode, expected[next], root.Device, false); e != nil {
				return e
			}
			if s.Kind == "directory" {
				if e = walk(next, depth+1); e != nil {
					return e
				}
			} else {
				if s.Kind != "file" {
					return errors.New("backup_special_member")
				}
				if examined, ok := observed[path.Join(dir, next)]; ok && examined != s {
					return errors.New("backup_member_changed")
				}
				// Recount the stored regular files, including verified.json itself.
				if s.Size < 0 || s.Size > maxBackupBytes-bytes {
					return errors.New("backup_receipt_totals_mismatch")
				}
				bytes += s.Size
			}
		}
		return nil
	}
	if e = walk("", 0); e != nil {
		return e
	}
	if len(seen) != len(expected) {
		return errors.New("backup_member_missing")
	}
	if after, e := c.fs.Stat(dir); e != nil || after != root {
		return errors.New("backup_root_changed")
	}
	if bytes != w.Bytes || uint64(len(seen)) != w.EntryCount {
		return errors.New("backup_receipt_totals_mismatch")
	}
	return nil
}
