//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func observeFolderTerminalProof(ctx context.Context, root *os.Root) (folderTerminalReceiptProof, error) {
	refuse := func() (folderTerminalReceiptProof, error) {
		return folderTerminalReceiptProof{}, fail("files_storage_unavailable")
	}
	raw, err := localRead(root, "state.json", stateMaxBytes)
	if err != nil {
		return refuse()
	}
	defer clear(raw)
	actual := [32]byte(sha256.Sum256(raw))
	var end folderMainTerminalProof
	if json.Unmarshal(raw, &end) != nil || end.Schema != folderMainProofSchema {
		return refuse()
	}
	p, err := observeFolderMainPreparation(end.Prepare)
	stamp, stampErr := time.Parse(folderCompletionStamp, end.Receipt.Finished)
	if err != nil || stampErr != nil || stamp.Before(p.Job.AdmittedAt) {
		return refuse()
	}
	expected := folderTerminalProofEnvelope(end.Prepare, p, stamp.Format(folderCompletionStamp))
	b, err := json.Marshal(expected)
	if err != nil || !bytes.Equal(raw, b) {
		return refuse()
	}
	storage, err := OpenPrivateFileInspection(filepath.Join(root.Name(), privateFileRootName))
	if err != nil {
		return refuse()
	}
	scope := p.Plan.Binding
	seen, inspectErr := fb.InspectBoundInitialNativeProof(ctx, storage, scope.OwnerID, scope.Epoch, scope.StoreID, scope.Incarnation)
	closeErr := storage.Close()
	again, recheckErr := localRead(root, "state.json", stateMaxBytes)
	defer clear(again)
	if inspectErr != nil || closeErr != nil || recheckErr != nil || sha256.Sum256(again) != actual ||
		!seen.Empty || seen.Unresolved != 0 || hex.EncodeToString(seen.Fingerprint[:]) != end.Receipt.Fingerprint {
		return refuse()
	}
	return end.Receipt, nil
}

func commitFolderMainTerminalProof(ctx context.Context, c *LocalIdentity, p initialFolderGuardPlan, admitted time.Time, frame []byte) error {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	prepared, err := buildFolderMainPreparationProof(c, p, admitted)
	if err != nil {
		return err
	}
	defer clear(prepared)
	return commitPreparedFolderTerminalLocked(ctx, c, p, admitted, frame, prepared, nil)
}

func commitPreparedFolderTerminalLocked(ctx context.Context, c *LocalIdentity, p initialFolderGuardPlan, admitted time.Time, frame, prepared []byte, claim func() error) error {
	return commitPreparedFolderTerminalObservedLocked(ctx, c, p, admitted, frame, prepared, claim, nil)
}

func validFolderTerminalCompletion(finished, admitted time.Time) bool {
	return finished.After(admitted) && len(finished.Format(folderCompletionStamp)) == len(folderCompletionStamp)
}

func commitPreparedFolderTerminalObservedLocked(ctx context.Context, c *LocalIdentity, p initialFolderGuardPlan, admitted time.Time, frame, prepared []byte, claim func() error, committed func([32]byte, [32]byte, folderTerminalReceiptProof)) error {

	refuse := func() error { return fail("files_storage_unavailable") }
	prepare, err := observeFolderMainPreparation(prepared)
	if err != nil || len(frame) == 0 || len(frame) > fb.MaxIndexBytes {
		return refuse()
	}
	h := sha256.Sum256(frame)
	if hex.EncodeToString(h[:]) != p.ExpectedMedia {
		return refuse()
	}
	// RFC3339 representation here is exactly fixed width at nanosecond
	// precision and UTC. Reserve the full encoded terminal before any
	// mutation; actual timestamp is sampled only after media inspection.
	reserve, err := json.Marshal(folderTerminalProofEnvelope(prepared, prepare, admitted.Format(folderCompletionStamp)))
	if err != nil || len(reserve) > stateMaxBytes || len(prepared) > stateMaxBytes {
		return refuse()
	}
	terminalBytes := len(reserve)
	clear(reserve)
	if claim != nil {
		if err = claim(); err != nil {
			return err
		}
	}
	c.spent = true
	if err = c.atomicWrite("state.json", prepared); err != nil {
		return err
	}
	held := func() bool {
		rootInfo, re := c.root.Stat(".")
		namedDir, de := os.Lstat(c.directory)
		lock, le := c.g.lock.Stat()
		namedLock, ne := c.root.Lstat("state.json.lock")
		if re != nil || de != nil || le != nil || ne != nil || !os.SameFile(c.directoryInfo, rootInfo) ||
			!os.SameFile(rootInfo, namedDir) || !privateFileDirectory(namedDir) || !os.SameFile(lock, namedLock) ||
			!localPrivateFile(c.g.lock, lock) || ctx.Err() != nil || localCheckAncestry(c.directory, false) != nil {
			return false
		}
		actual, e := localRead(c.root, "state.json", stateMaxBytes)
		defer clear(actual)
		return e == nil && bytes.Equal(actual, prepared)
	}
	if !held() {
		return refuse()
	}
	path := filepath.Join(c.directory, privateFileRootName)
	storage, err := CreatePrivateFileStorage(path)
	if err != nil {
		return err
	}
	written, writeErr := storage.Commit(fb.ImageIdentity{}, frame)
	closeErr := storage.Close()
	if writeErr != nil || closeErr != nil || !written.Durable {
		return refuse()
	}
	before, err := os.Lstat(path)
	if err != nil {
		return refuse()
	}
	read, err := OpenPrivateFileInspection(path)
	if err != nil {
		return refuse()
	}
	b := p.Binding
	seen, inspectErr := fb.InspectBoundInitialNativeProof(ctx, read, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	readErr := read.Close()
	after, afterErr := os.Lstat(path)
	if inspectErr != nil || readErr != nil || afterErr != nil || !privateFileSame(before, after) ||
		!seen.Empty || seen.Unresolved != 0 || seen.Fingerprint != h || !held() {
		return refuse()
	}
	finished := time.Now().UTC()
	if !validFolderTerminalCompletion(finished, admitted) {
		return refuse()
	}
	envelope := folderTerminalProofEnvelope(prepared, prepare, finished.Format(folderCompletionStamp))
	terminal, err := json.Marshal(envelope)
	if err != nil || len(terminal) != terminalBytes {
		return refuse()
	}
	defer clear(terminal)
	if err = c.atomicWrite("state.json", terminal); err != nil {
		return err
	}
	if committed != nil {
		committed(sha256.Sum256(terminal), h, envelope.Receipt)
	}
	return nil
}
