package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

const externalFolderMediaUpgradeBlocker = "enrolled_folder_media_not_verified"

type enrolledFolderMediaObservation struct {
	registration []byte
	scope        MountedFolderMediaReviewScope
	index        [32]byte
}

func (o enrolledFolderMediaObservation) same(other enrolledFolderMediaObservation) bool {
	return bytes.Equal(o.registration, other.registration) && o.index == other.index &&
		o.scope == other.scope
}

// Observe only a registered external folder store, not the legacy flat
// companion in the app root. Bad media does not bar management-only restart.
func observeEnrolledFolderMedia(root *os.Root, book *identity.Book, probe func(ownedFolderRegistration) (MountedFolderMediaReviewScope, [32]byte, error)) (enrolledFolderMediaObservation, error) {
	bad := errors.New(externalFolderMediaUpgradeBlocker)
	raw, e := localRead(root, ownedFolderRegistrationName, 4096)
	if e != nil {
		return enrolledFolderMediaObservation{}, bad
	}
	out := enrolledFolderMediaObservation{registration: raw}
	if raw == nil {
		return out, nil
	}
	b, ok := decodeOwnedFolderRegistration(raw)
	if !ok {
		clear(raw)
		return enrolledFolderMediaObservation{}, bad
	}
	if b.MediaRoot == "" {
		clear(raw)
		return enrolledFolderMediaObservation{}, bad
	}
	if book == nil || book.Epoch() != b.Epoch {
		clear(raw)
		return enrolledFolderMediaObservation{}, bad
	}
	for _, a := range book.Accounts() {
		if a.ID == b.Owner && a.Role == "owner" && !a.Scoped && !a.Deleted && !a.Disabled {
			out.scope, out.index, e = probe(b)
			if e == nil && out.scope.MountID != 0 {
				return out, nil
			}
			break
		}
	}
	clear(raw)
	return enrolledFolderMediaObservation{}, bad
}

func observeRecoveryEnrolledFolderMedia(root *os.Root, book *identity.Book) (enrolledFolderMediaObservation, error) {
	return observeEnrolledFolderMedia(root, book, func(b ownedFolderRegistration) (MountedFolderMediaReviewScope, [32]byte, error) {
		bad := errors.New(externalFolderMediaUpgradeBlocker)
		path, e := b.mediaPath(root.Name())
		if e != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		pin, e := b.nativeMediaPin(root.Name())
		if e != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		// This existing open path opens and scans descriptor-bound media but
		// does not create, recover, commit or open a mutable FolderMedia.
		s, e := openPrivateFileStoragePinned(path, pin)
		if e != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		defer s.Close()
		first, e := s.upgradeMediaReviewScope(root.Name(), b.MediaRoot)
		if e != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		im, e := s.Load()
		defer clear(im.Raw)
		if e != nil || !im.Identity.Present {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		catalog, e := fb.ColdEnrolledFolderCatalog(im.Raw, b.FolderBinding)
		if e != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		inventory, e := s.Scan()
		if e != nil || !matchUpgradeMediaInventory(catalog, inventory, int64(len(im.Raw))) {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		final, e := s.upgradeMediaReviewScope(root.Name(), b.MediaRoot)
		if e != nil || final != first {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		if s.Close() != nil {
			return MountedFolderMediaReviewScope{}, [32]byte{}, bad
		}
		return first, im.Identity.SHA256, nil
	})
}

// No content hashing or backup claim: only the canonical manifest and checked
// index/storage entries at this observation. Refuse unfamiliar or extra names.
func matchUpgradeMediaInventory(catalog []fb.ColdMountedMediaBlob, inventory fb.Inventory, indexBytes int64) bool {
	expected := map[string]int64{privateFileIndex: indexBytes}
	var size int64
	for _, blob := range catalog {
		n := string(blob.ID)
		if _, known := expected[n]; known || blob.Bytes < 0 {
			return false
		}
		expected[n] = blob.Bytes
		size += blob.Bytes
	}
	if size != inventory.PayloadBytes || len(expected) != len(inventory.Entries) {
		return false
	}
	for _, entry := range inventory.Entries {
		n, found := expected[entry.Name]
		if !found || n != entry.Bytes || entry.Kind != "file" {
			return false
		}
		delete(expected, entry.Name)
	}
	return len(expected) == 0
}

// InspectNativeUpgradeEnrolledMedia is a read-only, upgrade-only check. The
// caller owns the stopped state lock. It never participates in service-check
// or ordinary startup and its result does not attest any backup of user bytes.
func InspectNativeUpgradeEnrolledMedia(directory, registrationSHA256 string) string {
	root, err := openLocalPrivateInputRoot(directory)
	if err != nil {
		return ""
	}
	defer root.Close()
	first, err := readRecoveryObservation(root)
	if err != nil {
		return ""
	}
	defer clearObservation(first)
	state, err := localDecodeState(first[0])
	if err != nil || state.Identity == nil || string(first[1]) != identityMarker || first[2] != nil {
		return ""
	}
	a, err := observeRecoveryEnrolledFolderMedia(root, state.Identity)
	if err != nil {
		return ""
	}
	defer clear(a.registration)
	h := sha256.Sum256(a.registration)
	if a.scope.MountID == 0 || hex.EncodeToString(h[:]) != registrationSHA256 {
		return ""
	}
	second, err := readRecoveryObservation(root)
	if err != nil {
		return ""
	}
	defer clearObservation(second)
	for i := range first {
		if !bytes.Equal(first[i], second[i]) || (first[i] == nil) != (second[i] == nil) {
			return ""
		}
	}
	b, err := observeRecoveryEnrolledFolderMedia(root, state.Identity)
	if err != nil {
		return ""
	}
	defer clear(b.registration)
	named, err := os.Lstat(root.Name())
	actual, statErr := root.Stat(".")
	if err != nil || statErr != nil || !os.SameFile(named, actual) || localCheckAncestry(root.Name(), false) != nil || !a.same(b) {
		return ""
	}
	receipt := sha256.Sum256(fmt.Appendf(nil, "mounted-v1:%x:%x:%d:%d:%d:%d", h, a.index, a.scope.MountID, a.scope.Inode, a.scope.DeviceMajor, a.scope.DeviceMinor))
	return hex.EncodeToString(receipt[:])
}
