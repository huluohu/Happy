package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// Only the mode preference is persistent. Other provider state is not saved.
const baiduRelayedModeName = "baidu-relayed-mode-v1.json"

type baiduRelayedModeRecord struct {
	Version int    `json:"version"`
	Binding string `json:"binding"`
	Mode    string `json:"mode"`
}

// BaiduRelayedModeBinding is not sent to the browser. It ties the choice to
// the existing approved source, original journal and the observed relay root.
func BaiduRelayedModeBinding(relay, id, folder, callback, journal, fingerprint string) string {
	info, err := os.Lstat(relay)
	disk, ok := baiduPairDirectoryIdentity(info)
	if err != nil || !ok || info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	raw, err := json.Marshal([]any{"baidu-relay-mode-v1", disk, id, folder, callback, journal, fingerprint})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func loadBaiduRelayedMode(root *os.Root, binding string) (string, error) {
	if !baiduPresetHash.MatchString(binding) {
		return "", fail("baidu_mode_unavailable")
	}
	raw, err := localRead(root, baiduRelayedModeName, 512)
	if err != nil {
		return "", fail("baidu_mode_unavailable")
	}
	if raw == nil {
		// The explicit boot-time sync opt-in was the old user's choice,
		// not an authorization to restore any prior consent or schedule.
		return "timed", nil
	}
	var record baiduRelayedModeRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || record.Binding != binding ||
		(record.Mode != "timed" && record.Mode != "manual") {
		return "", fail("baidu_mode_unavailable")
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", fail("baidu_mode_unavailable")
	}
	return record.Mode, nil
}

// ReadBaiduRelayedMode loads an already host-admitted profile's preference
// at startup; it has no provider traffic and does not construct any leases.
func (g *Gateway) ReadBaiduRelayedMode(binding string) (string, error) {
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	return loadBaiduRelayedMode(root, binding)
}

func (g *Gateway) SaveBaiduRelayedMode(ctx context.Context, p Principal, binding, expected, next string, retire func()) error {
	bad := func() error { return fail("baidu_mode_unavailable") }
	if ctx.Err() != nil || p.Scoped || p.Role != "owner" || (next != "timed" && next != "manual") || expected == next || retire == nil {
		return bad()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Identity == nil || g.authorizeLocked(p, true) != nil {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return bad()
	}
	defer root.Close()
	mode, err := loadBaiduRelayedMode(root, binding)
	if err != nil || mode != expected || ctx.Err() != nil {
		return bad()
	}
	raw, err := json.Marshal(baiduRelayedModeRecord{1, binding, next})
	if err != nil {
		return bad()
	}
	retire()
	if err := writeStoragePreset(root, baiduRelayedModeName, raw); err != nil {
		return err
	}
	verified, err := loadBaiduRelayedMode(root, binding)
	if err != nil || verified != next {
		return ErrStoragePresetDurabilityUnknown
	}
	return nil
}
