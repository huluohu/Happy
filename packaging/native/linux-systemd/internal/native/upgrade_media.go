package native

import (
	"bytes"
	"encoding/json"
	"errors"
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
