package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
)

const official115DeviceProfileName = "official115-device-v1.json"

// Official115DeviceProfile stores only the reviewed routing choices, never a
// device challenge, provider credential, authorization or running task.
type Official115DeviceProfile struct {
	AppID          string `json:"appId"`
	Folder         string `json:"folder"`
	DownloadOrigin string `json:"downloadOrigin"`
}

type official115DeviceRecord struct {
	Version int                      `json:"version"`
	Profile Official115DeviceProfile `json:"profile"`
}

func (p Official115DeviceProfile) validShape() bool {
	return len(p.AppID) > 0 && len(p.AppID) <= 192 && len(p.Folder) > 0 && len(p.Folder) <= 20 &&
		p.Folder != "0" && len(p.DownloadOrigin) > 0 && len(p.DownloadOrigin) <= 261
}

func readOfficial115DeviceProfile(root *os.Root) (Official115DeviceProfile, error) {
	var zero Official115DeviceProfile
	raw, err := localRead(root, official115DeviceProfileName, 1024)
	if err != nil || raw == nil {
		return zero, err
	}
	var record official115DeviceRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || !record.Profile.validShape() {
		return zero, fail("official115_setup_unavailable")
	}
	if exact, err := json.Marshal(record); err != nil || !bytes.Equal(exact, raw) {
		return zero, fail("official115_setup_unavailable")
	}
	return record.Profile, nil
}

func (g *Gateway) ReadOfficial115DeviceProfile() (Official115DeviceProfile, error) {
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return Official115DeviceProfile{}, err
	}
	defer root.Close()
	return readOfficial115DeviceProfile(root)
}

func (g *Gateway) SaveOfficial115DeviceProfile(ctx context.Context, p Principal, expected, next Official115DeviceProfile) error {
	denied := func() error { return fail("official115_setup_unavailable") }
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
	found, err := readOfficial115DeviceProfile(root)
	if err != nil || found != expected || ctx.Err() != nil {
		return denied()
	}
	wire, err := json.Marshal(official115DeviceRecord{1, next})
	if err != nil {
		return denied()
	}
	if err := writeStoragePreset(root, official115DeviceProfileName, wire); err != nil {
		return err
	}
	confirmed, err := readOfficial115DeviceProfile(root)
	if err != nil || confirmed != next {
		return ErrStoragePresetDurabilityUnknown
	}
	return nil
}
