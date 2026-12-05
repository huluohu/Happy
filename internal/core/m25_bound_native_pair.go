//go:build happy_m25_native_proof

package core

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

// inspectBoundInitialFolderPair is an isolated cold proof. The pinned main
// digest and separately anchored typed plan/job come from the test's trusted
// context, never the candidate marker or companion. The open management root
// is an identity observation, not an exclusive process lock.
func inspectBoundInitialFolderPair(ctx context.Context, root *os.Root, mainSHA [32]byte, marker []byte, plan initialFolderGuardPlan, jobs []initialFolderGuardJob, now time.Time) (initialFolderGuard, error) {
	refuse := func() (initialFolderGuard, error) { return initialFolderGuard{}, fail("files_storage_unavailable") }
	if root == nil || ctx.Err() != nil {
		return refuse()
	}
	directory, e := root.Stat(".")
	main, me := root.Lstat("state.json")
	if e != nil || me != nil {
		return refuse()
	}
	readManagement := func() ([]byte, error) {
		named, e := os.Lstat(root.Name())
		before, be := root.Lstat("state.json")
		if e != nil || be != nil || !os.SameFile(directory, named) || !privateFileSame(main, before) ||
			!privateFileDirectory(named) || localCheckAncestry(root.Name(), false) != nil {
			return nil, fail("files_storage_unavailable")
		}
		data, e := localRead(root, "state.json", stateMaxBytes)
		after, ae := root.Lstat("state.json")
		if e != nil || ae != nil || !privateFileSame(main, after) || sha256.Sum256(data) != mainSHA {
			clear(data)
			return nil, fail("files_storage_unavailable")
		}
		return data, nil
	}
	raw, e := readManagement()
	if e != nil {
		return refuse()
	}
	defer clear(raw)
	state, e := localDecodeState(raw)
	if e != nil || state.Identity == nil || state.WriteBlocked || state.PrivateFiles != nil {
		return refuse()
	}
	expected, e := deriveInitialFolderGuard(*state.Identity, state.Version, plan, jobs, now)
	if e != nil || expected.Phase != "ready" || !exactInitialFolderGuard(marker, expected) {
		return refuse()
	}

	path := filepath.Join(root.Name(), privateFileRootName)
	before, e := os.Lstat(path)
	if e != nil {
		return refuse()
	}
	media, e := OpenPrivateFileInspection(path)
	if e != nil {
		return refuse()
	}
	b := expected.Binding
	got, inspectErr := fb.InspectBoundInitialNativeProof(ctx, media, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	closeErr := media.Close()
	after, afterErr := os.Lstat(path)
	if inspectErr != nil || closeErr != nil || afterErr != nil || !privateFileSame(before, after) || ctx.Err() != nil {
		return refuse()
	}
	current, e := readManagement()
	if e != nil {
		return refuse()
	}
	clear(current)
	return validateInitialFolderGuard(marker, *state.Identity, state.Version, plan, jobs, &got, now)
}
