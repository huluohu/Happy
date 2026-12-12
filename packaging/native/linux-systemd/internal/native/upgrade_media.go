package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

var (
	errUpgradeUserMediaUnavailable = errors.New("upgrade_enrolled_folder_check_unavailable")
	errUpgradeUserMediaUnverified  = errors.New("upgrade_enrolled_folder_media_not_verified")
)

const upgradeUserMediaCommand = "folders-upgrade-media-check"
const upgradeFolderRegistration = "file-folders-enrolled-v1.json"

// The media probe deliberately returns no receipt for both absent and
// legacy app-only registrations. That exemption must not make them
// interchangeable during an upgrade. Bind this one file to the stopped
// inventory without rescanning the entire data tree or opening user media.
func upgradeRegistrationIdentity(c Custody, lease io.Closer, inv TreeInventory) (ObjectIdentity, error) {
	owned, ok := c.(*ownedCustody)
	if !ok || owned == nil {
		return ObjectIdentity{}, errUpgradeUserMediaUnavailable
	}
	// Upgrade already proved the manager stopped. Recheck only the same
	// operation custody and held state lease around this bounded read.
	if err := checkRegistrationLease(owned, lease); err != nil {
		return ObjectIdentity{}, err
	}
	var expected TreeEntry
	for _, entry := range inv.Entries {
		if entry.Name == upgradeFolderRegistration {
			expected = entry
			break
		}
	}
	name := path.Join(owned.paths.Data, upgradeFolderRegistration)
	before, err := owned.fs.Stat(name)
	if expected.Name == "" {
		if errors.Is(err, os.ErrNotExist) {
			if _, again := owned.fs.Stat(name); errors.Is(again, os.ErrNotExist) {
				return ObjectIdentity{}, checkRegistrationLease(owned, lease)
			}
		}
		return ObjectIdentity{}, errUpgradeUserMediaUnverified
	}
	if err != nil {
		return ObjectIdentity{}, errUpgradeUserMediaUnverified
	}
	raw, err := readPinnedRegistration(owned, name, before)
	if err != nil {
		return ObjectIdentity{}, err
	}
	defer clear(raw)
	got := TreeEntry{Name: upgradeFolderRegistration, Kind: before.Kind, Mode: before.Mode,
		UID: before.UID, GID: before.GID, Device: before.Device, Inode: before.Inode,
		Size: before.Size, SHA256: digest(raw)}
	if got != expected {
		return ObjectIdentity{}, errUpgradeUserMediaUnverified
	}
	if err := checkRegistrationLease(owned, lease); err != nil {
		return ObjectIdentity{}, err
	}
	return before, nil
}

func readPinnedRegistration(owned *ownedCustody, name string, before ObjectIdentity) ([]byte, error) {
	if before.Size <= 0 || before.Size > 4096 ||
		validateObject(before, owned.owner.UID, owned.owner.GID, 0600, "file", owned.state.identity.Device, false) != nil {
		return nil, errUpgradeUserMediaUnverified
	}
	file, opened, err := owned.fs.Open(name)
	if err != nil {
		return nil, errUpgradeUserMediaUnverified
	}
	if opened != before {
		_ = file.Close()
		return nil, errUpgradeUserMediaUnverified
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	closeErr := file.Close()
	after, statErr := owned.fs.Stat(name)
	if err != nil || closeErr != nil || statErr != nil || before != after || int64(len(raw)) != before.Size {
		clear(raw)
		return nil, errUpgradeUserMediaUnverified
	}
	return raw, nil
}
func checkRegistrationLease(owned *ownedCustody, lease io.Closer) error {
	state := owned.state
	if state == nil || lease != state || state.custody != owned || state.closed || state.lock == nil || state.file == nil {
		return errUpgradeUserMediaUnavailable
	}
	if err := owned.guard(); err != nil {
		return errors.Join(errUpgradeUserMediaUnavailable, err)
	}
	lock, err := owned.fs.Stat(path.Join(owned.paths.Data, "state.json.lock"))
	if err != nil || lock != state.identity {
		return errUpgradeUserMediaUnavailable
	}
	return nil
}

type upgradeFolderRecord struct {
	Store string `json:"store"`
	Owner string `json:"owner"`
	Epoch string `json:"epoch"`
}

// A known old, canonical app-only registration has no user mount to assess.
// Any unrecognized shape cannot confer that exemption.
func upgradeAppOnlyFolder(raw []byte) bool {
	var r upgradeFolderRecord
	if decodeClosed(raw, 4096, &r) != nil ||
		len(r.Store) != 35 || !strings.HasPrefix(r.Store, "fs-") || !hashPattern.MatchString(r.Store[3:]+r.Store[3:]) ||
		!hashPattern.MatchString(r.Owner) || !hashPattern.MatchString(r.Epoch) {
		return false
	}
	canonical, err := json.Marshal(r)
	return err == nil && bytes.Equal(canonical, raw)
}

func upgradeFolderCheckNeeded(fs fsAccess, owner Owner) (string, error) {
	name := path.Join(ProductionPaths().Data, upgradeFolderRegistration)
	before, err := fs.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		if _, again := fs.Stat(name); errors.Is(again, os.ErrNotExist) {
			return "", nil
		}
		return "", errUpgradeUserMediaUnavailable
	}
	if err != nil || before.Kind != "file" || before.Mode != 0600 || before.Links != 1 ||
		before.UID != owner.UID || before.Size <= 0 || before.Size > 4096 {
		return "", errUpgradeUserMediaUnavailable
	}
	raw, err := readBounded(fs, name, 4096)
	defer clear(raw)
	after, statErr := fs.Stat(name)
	if err != nil || statErr != nil || before != after {
		return "", errUpgradeUserMediaUnavailable
	}
	if upgradeAppOnlyFolder(raw) {
		return "", nil
	}
	return digest(raw), nil
}

func parseUpgradeUserMediaObservation(raw []byte) (string, error) {
	// The exact encoder omits receipt only on the refusal variant. The
	// affirmative variant must instead contain both closed fields.
	if len(raw) <= 256 && bytes.Equal(bytes.TrimSpace(raw), []byte(`{"status":"media_unverified"}`)) {
		return "", errUpgradeUserMediaUnverified
	}
	var status struct {
		Status  string `json:"status"`
		Receipt string `json:"receipt"`
	}
	if decodeClosed(raw, 256, &status) == nil && status.Status == "verified" && hashPattern.MatchString(status.Receipt) {
		return status.Receipt, nil
	}
	return "", errUpgradeUserMediaUnavailable
}
