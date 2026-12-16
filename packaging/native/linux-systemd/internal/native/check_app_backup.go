package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

// CheckAppBackup verifies one previously approved app-only backup, never
// searching for an ID, repairing metadata, opening user media or running a
// service-manager mutation. The externally kept exact receipt hash is required.
func CheckAppBackup(ctx context.Context, h ControllerHost, id, pin string) (out AppBackupResult, err error) {
	out = AppBackupResult{Operation: "check-app-backup", Scope: "application-only", Status: "refused", Code: "invalid_backup_pin"}
	defer func() {
		if err != nil {
			out.BackupID, out.ReceiptSHA256 = "", ""
			out.Status = "refused"
			if errors.Is(err, ErrOutcomeUnknown) {
				out.Status, out.Code = "unknown", "observation_uncertain"
			}
		}
	}()
	if !validID(id) || !hashPattern.MatchString(pin) {
		return out, ErrUnavailable
	}
	out.Code = "stopped_install_required"
	if h == nil {
		return out, ErrUnavailable
	}
	c, before, live, _, _, err := openEstablished(ctx, h)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(c.Close())) }()
	lease, stopped, err := lockStopped(ctx, h, c)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	owned, ok := c.(*ownedCustody)
	if !ok || before.BootID != stopped.BootID || before.Account.Name != stopped.Account.Name ||
		before.Account.UID != stopped.Account.UID || before.Account.GID != stopped.Account.GID {
		return out, ErrUnavailable
	}
	out.Code = "backup_unverified"
	control := path.Join(owned.paths.Control, "backups")
	base, err := owned.fs.Stat(control)
	if err != nil || validateObject(base, 0, 0, 0700, "directory", base.Device, false) != nil {
		return out, ErrUnavailable
	}
	dir := path.Join(control, id)
	image, err := owned.fs.Stat(dir)
	if err != nil || validateObject(image, 0, 0, 0700, "directory", base.Device, false) != nil {
		return out, ErrUnavailable
	}
	envelope, receiptID, err := readPinnedAppEnvelope(owned.fs, dir, id, pin, image.Device)
	if err != nil {
		return out, err
	}
	inv, err := readAppBackupInventory(owned.fs, dir, image.Device, envelope, live.Owner)
	if err != nil {
		return out, err
	}
	// The independently pinned envelope seals the historical metadata;
	// an older backup need not describe the currently selected release.
	meta, err := readBounded(owned.fs, path.Join(dir, "metadata", "receipt.json"), transactionLimit)
	if err != nil {
		return out, err
	}
	defer clear(meta)
	var installed InstallationReceipt
	if err = decodeClosed(meta, transactionLimit, &installed); err != nil || installed.InstallID != live.InstallID || installed.Owner != live.Owner ||
		installed.RetainedData {
		return out, ErrUnavailable
	}
	if err = owned.verifyBackup(envelope, inv, &installed); err != nil {
		return out, err
	}
	again, afterReceipt, err := readPinnedAppEnvelope(owned.fs, dir, id, pin, image.Device)
	if err != nil || again != envelope || afterReceipt != receiptID {
		return out, ErrUnavailable
	}
	current, e := owned.fs.Stat(dir)
	root, r := owned.fs.Stat(control)
	if e != nil || r != nil || current != image || root != base || ctx.Err() != nil {
		return out, ErrUnavailable
	}
	if err = owned.cold(); err != nil {
		return out, err
	}
	out.Status, out.Code, out.BackupID, out.ReceiptSHA256 = "verified", "", id, pin
	return out, nil
}

func readPinnedAppEnvelope(fs fsAccess, dir, id, pin string, device uint64) (BackupReceipt, ObjectIdentity, error) {
	name := path.Join(dir, "verified.json")
	f, info, err := fs.Open(name)
	if err != nil {
		return BackupReceipt{}, ObjectIdentity{}, err
	}
	defer f.Close()
	if validateObject(info, 0, 0, 0600, "file", device, false) != nil || info.Size < 1 || info.Size > 16<<10 {
		return BackupReceipt{}, ObjectIdentity{}, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, info.Size+1))
	defer clear(raw)
	current, e := fs.Stat(name)
	if err != nil || e != nil || info != current || int64(len(raw)) != info.Size || digest(raw) != pin {
		return BackupReceipt{}, ObjectIdentity{}, ErrUnavailable
	}
	envelope, err := decodeAppBackupEnvelope(raw)
	if err != nil || envelope.Content.ID != id {
		return BackupReceipt{}, ObjectIdentity{}, ErrUnavailable
	}
	return envelope.Content, info, nil
}

// Bound decoder lookahead per token/entry instead of reading a large inventory
// blob at once. A valid name consists of at most maxBackupDepth components
// with at most 255 bytes each (64 KiB also covers JSON escaping generously).
func readAppBackupInventory(fs fsAccess, dir string, device uint64, w BackupReceipt, owner Owner) (TreeInventory, error) {
	bad := func() (TreeInventory, error) { return TreeInventory{}, errors.New("backup_inventory_unverified") }
	name := path.Join(dir, "inventory.json")
	f, info, e := fs.Open(name)
	if e != nil {
		return bad()
	}
	defer f.Close()
	if validateObject(info, 0, 0, 0600, "file", device, false) != nil || info.Size < 1 || info.Size > w.Bytes {
		return bad()
	}
	source := io.NewSectionReader(f, 0, info.Size)
	limited := &io.LimitedReader{R: source, N: 512}
	decoder := json.NewDecoder(limited)
	token := func(want any) bool { got, err := decoder.Token(); return err == nil && got == want }
	var inv TreeInventory
	if !token(json.Delim('{')) || !token("inventorySHA256") || decoder.Decode(&inv.SHA256) != nil || inv.SHA256 != w.InventorySHA256 ||
		!token("bytes") || decoder.Decode(&inv.Bytes) != nil || inv.Bytes < 0 || inv.Bytes > w.Bytes ||
		!token("entryCount") || decoder.Decode(&inv.EntryCount) != nil || inv.EntryCount < 1 || inv.EntryCount > w.EntryCount ||
		inv.EntryCount > maxBackupEntries || !token("entries") || !token(json.Delim('[')) {
		return bad()
	}
	inv.Entries = make([]TreeEntry, 0, min(inv.EntryCount, 1024))
	dirs := map[string]bool{}
	seen := map[string]bool{}
	var total int64
	for range inv.EntryCount {
		cursor, e := source.Seek(0, io.SeekCurrent)
		if e != nil {
			return bad()
		}
		limited.N = (64 << 10) - (cursor - decoder.InputOffset())
		if limited.N <= 0 || !decoder.More() {
			return bad()
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return bad()
		}
		var entry TreeEntry
		if decodeClosed(raw, 64<<10, &entry) != nil || entry.UID != owner.UID || entry.GID != owner.GID ||
			entry.Inode == 0 || entry.Size < 0 || seen[entry.Name] {
			return bad()
		}
		if len(inv.Entries) == 0 {
			if entry.Name != "" || entry.Kind != "directory" {
				return bad()
			}
		} else {
			if !validReadbackInventoryName(entry.Name) || entry.Device != inv.Entries[0].Device {
				return bad()
			}
			parent := path.Dir(entry.Name)
			if parent == "." {
				parent = ""
			}
			if !dirs[parent] {
				return bad()
			}
		}
		switch entry.Kind {
		case "directory":
			if entry.Mode != 0700 || entry.SHA256 != "" {
				return bad()
			}
			dirs[entry.Name] = true
		case "file":
			if entry.Mode != 0600 || !hashPattern.MatchString(entry.SHA256) || entry.Size > inv.Bytes-total {
				return bad()
			}
			total += entry.Size
		default:
			return bad()
		}
		seen[entry.Name] = true
		inv.Entries = append(inv.Entries, entry)
	}
	cursor, e := source.Seek(0, io.SeekCurrent)
	if e != nil {
		return bad()
	}
	limited.N = 512 - (cursor - decoder.InputOffset())
	if limited.N <= 0 || total != inv.Bytes || !token(json.Delim(']')) || !token(json.Delim('}')) || decoder.InputOffset() != info.Size {
		return bad()
	}
	after, e := fs.Stat(name)
	h := sha256.New()
	if e != nil || after != info || writeEntries(h, inv.Entries) != nil || hex.EncodeToString(h.Sum(nil)) != w.InventorySHA256 {
		return bad()
	}
	return inv, nil
}

func validReadbackInventoryName(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	fields := strings.Split(name, "/")
	if len(fields) > maxBackupDepth {
		return false
	}
	for _, part := range fields {
		if part == "" || part == "." || part == ".." || len(part) > 255 {
			return false
		}
	}
	return true
}
