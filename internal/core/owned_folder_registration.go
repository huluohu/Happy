package core

import (
	"bytes"
	"encoding/json"
	"os"

	fb "happy.local/happy/internal/filebrowser"
)

const ownedFolderLargeMediaV1 = fb.MountedFolderMediaProfile

// The old format omits MediaRoot. That encoding and its previous paths
// remain valid even when a separate mount is newly attached.
type ownedFolderRegistration struct {
	fb.FolderBinding
	MediaRoot string `json:"mediaRoot,omitempty"`
}

func decodeOwnedFolderRegistration(raw []byte) (ownedFolderRegistration, bool) {
	var b ownedFolderRegistration
	if json.Unmarshal(raw, &b) != nil || b.Store == "" || b.Owner == "" || b.Epoch == "" || !b.validLargeMediaProfile() {
		return b, false
	}
	canonical, err := json.Marshal(b)
	return b, err == nil && bytes.Equal(raw, canonical)
}

func (b ownedFolderRegistration) validLargeMediaProfile() bool {
	return b.LargeMediaProfile == "" ||
		b.LargeMediaProfile == ownedFolderLargeMediaV1 && b.MediaRoot != ""
}

// New intake reserves media on a physically independent filesystem; a
// second mount of the application device does not qualify. Legacy folders
// may continue to use their existing placement and payload limits.
func ownedFolderSeparateDevices(app, media os.FileInfo) bool {
	if app == nil || media == nil || !app.IsDir() || !media.IsDir() {
		return false
	}
	appDev, aok := privateFileDevice(app)
	mediaDev, mok := privateFileDevice(media)
	return aok && mok && appDev != mediaDev
}
