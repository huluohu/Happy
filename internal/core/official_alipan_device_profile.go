package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const officialAlipanDeviceProfileName = "official-alipan-device-v1.json"

// OfficialAlipanDeviceProfile stores only the reviewed routing choices, never a
// device challenge, provider credential, authorization or running task.
type OfficialAlipanDeviceProfile struct {
	AppID          string `json:"appId"`
	Account        string `json:"account"`
	Drive          string `json:"drive"`
	Folder         string `json:"folder"`
	DownloadOrigin string `json:"downloadOrigin"`
}

type officialAlipanDeviceRecord struct {
	Version int                         `json:"version"`
	Profile OfficialAlipanDeviceProfile `json:"profile"`
}

func (p OfficialAlipanDeviceProfile) validShape() bool {
	return len(p.AppID) > 0 && len(p.AppID) <= 192 && len(p.Account) > 0 && len(p.Account) <= 192 &&
		len(p.Drive) > 0 && len(p.Drive) <= 192 && len(p.Folder) > 0 && len(p.Folder) <= 192 &&
		!strings.EqualFold(p.Folder, "root") && len(p.DownloadOrigin) > 0 && len(p.DownloadOrigin) <= 261
}

func readOfficialAlipanDeviceProfile(root *os.Root) (OfficialAlipanDeviceProfile, error) {
	var zero OfficialAlipanDeviceProfile
	raw, err := localRead(root, officialAlipanDeviceProfileName, 2048)
	if err != nil || raw == nil {
		return zero, err
	}
	var record officialAlipanDeviceRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || !record.Profile.validShape() {
		return zero, fail("alipan_setup_unavailable")
	}
	if exact, err := json.Marshal(record); err != nil || !bytes.Equal(exact, raw) {
		return zero, fail("alipan_setup_unavailable")
	}
	return record.Profile, nil
}

func (g *Gateway) ReadOfficialAlipanDeviceProfile() (OfficialAlipanDeviceProfile, error) {
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return OfficialAlipanDeviceProfile{}, err
	}
	defer root.Close()
	return readOfficialAlipanDeviceProfile(root)
}

func (g *Gateway) SaveOfficialAlipanDeviceProfile(ctx context.Context, p Principal, expected, next OfficialAlipanDeviceProfile) error {
	denied := func() error { return fail("alipan_setup_unavailable") }
	if ctx.Err() != nil || p.Scoped || p.Role != "owner" || !next.validShape() {
		return denied()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Identity == nil || g.authorizeLocked(p, true) != nil {
		return denied()
	}
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return denied()
	}
	defer root.Close()
	found, err := readOfficialAlipanDeviceProfile(root)
	if err != nil || found != expected || ctx.Err() != nil {
		return denied()
	}
	wire, err := json.Marshal(officialAlipanDeviceRecord{1, next})
	if err != nil {
		return denied()
	}
	if err := writeStoragePreset(root, officialAlipanDeviceProfileName, wire); err != nil {
		return err
	}
	confirmed, err := readOfficialAlipanDeviceProfile(root)
	if err != nil || confirmed != next {
		return ErrStoragePresetDurabilityUnknown
	}
	return nil
}
