//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"
)

// The caller holds the existing native enrolled-identity lease. It commits
// main evidence only: no companion open/mkdir, feature activation, or retry.
func commitFolderMainPreparationProof(c *LocalIdentity, approved initialFolderGuardPlan, now time.Time) error {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	raw, err := buildFolderMainPreparationProof(c, approved, now)
	if err != nil {
		return err
	}
	defer clear(raw)
	c.spent = true
	return c.atomicWrite("state.json", raw)
}

func buildFolderMainPreparationProof(c *LocalIdentity, approved initialFolderGuardPlan, now time.Time) ([]byte, error) {
	if e := c.checkLocked(); e != nil {
		return nil, e
	}
	if c.pending != nil || string(c.marker) != identityMarker || c.g.state.Identity == nil || c.g.state.WriteBlocked || c.g.state.PrivateFiles != nil {
		return nil, fail("files_storage_unavailable")
	}
	if _, e := c.root.Lstat(privateFileRootName); !os.IsNotExist(e) {
		return nil, fail("files_storage_unavailable")
	}
	planBytes, e := json.Marshal(approved)
	if e != nil {
		return nil, fail("files_storage_unavailable")
	}
	// Fixture admission, not a real live approval or standalone credential.
	digest := sha256.Sum256(planBytes)
	j := initialFolderGuardJob{approved.JobID, approved.PlanID, approved.Purpose, approved.Binding.OwnerID, approved.StateVersion, hex.EncodeToString(digest[:]), "running", now}
	guard, e := deriveInitialFolderGuard(*c.g.state.Identity, c.g.state.Version, approved, []initialFolderGuardJob{j}, now)
	if e != nil {
		return nil, e
	}
	outer := folderMainPrepareProof{folderMainProofSchema, bytes.Clone(c.source), approved, j, guard, nil}
	raw, e := json.Marshal(outer)
	if e != nil || len(raw) > stateMaxBytes {
		return nil, fail("files_storage_unavailable")
	}
	before, e := observeFolderMainPreparation(raw)
	if e != nil || !bytes.Equal(before.Base, c.source) {
		return nil, fail("files_storage_unavailable")
	}
	return raw, nil
}
