//go:build happy_m25_native_proof

package core

import (
	"context"
	"encoding/json"

	fb "happy.local/happy/internal/filebrowser"
)

// This draft marker is accepted only under the explicit proof tag. It is a
// detached input accompanying the incumbent guard, not a persisted schema,
// caller authority, runtime format selector, or permission to restore.
type pairedFolderFormat string

const (
	pairedFolderLegacy pairedFolderFormat = "legacy"
	pairedFolderV3     pairedFolderFormat = "folders-v3"
)

type pairedFolderMarker struct {
	Schema  int                `json:"schema"`
	Format  pairedFolderFormat `json:"format"`
	StoreID string             `json:"storeId"`
	Phase   string             `json:"phase"`
}

type pairedFolderObservation struct {
	Phase       string
	Fingerprint [32]byte
}

func inspectPairedFolderCandidate(path string, s diskState, raw []byte) (pairedFolderObservation, error) {
	refuse := func() (pairedFolderObservation, error) {
		return pairedFolderObservation{}, fail("files_storage_unavailable")
	}
	if len(raw) > 256 || s.PrivateFiles == nil || s.WriteBlocked || validatePrivateFilesState(s) != nil {
		return refuse()
	}
	keys := []string{"schema", "format", "storeId", "phase"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return refuse()
	}
	var m pairedFolderMarker
	if e := json.Unmarshal(raw, &m); e != nil || m.Schema != 1 || m.StoreID != s.PrivateFiles.StoreID || m.Phase != s.PrivateFiles.Phase {
		return refuse()
	}
	var inspect privateFileMediaInspector
	switch m.Format {
	case pairedFolderLegacy:
		inspect = fb.Inspect
	case pairedFolderV3:
		inspect = fb.InspectFolderTestStore
	default:
		return refuse()
	}
	// The caller owns main-state/cold custody, just as in the legacy
	// companion path. Do not open the write-capable Store or retry a codec.
	strict := func(ctx context.Context, media fb.ReadStorage, id string) (fb.Inspection, error) {
		got, err := inspect(ctx, media, id)
		if err != nil || got.Unresolved != 0 {
			return fb.Inspection{}, fail("files_storage_unavailable")
		}
		return got, nil
	}
	read, err := inspectPairedFileCompanion(path, s, strict)
	if err != nil {
		return refuse()
	}
	return pairedFolderObservation{Phase: m.Phase, Fingerprint: read.fingerprint}, nil
}
