package core

import (
	"context"
	"crypto/sha256"
	"happy.local/happy/internal/filebrowser"
	"os"
	"path/filepath"
)

type fileCompanionObservation struct {
	present     bool
	info        os.FileInfo
	fingerprint [32]byte
	unresolved  int
}

// Purely observational. Never Open the runtime Store, create a lock/root, expire
// stages, generate capabilities or clean entries. The caller owns main custody.
func inspectFileCompanion(path string, s diskState) (fileCompanionObservation, error) {
	return inspectPairedFileCompanion(path, s, filebrowser.Inspect)
}

type privateFileMediaInspector func(context.Context, filebrowser.ReadStorage, string) (filebrowser.Inspection, error)

func inspectPairedFileCompanion(path string, s diskState, inspect privateFileMediaInspector) (fileCompanionObservation, error) {
	failResult := func() (fileCompanionObservation, error) {
		return fileCompanionObservation{}, fail("files_storage_unavailable")
	}
	root := filepath.Join(filepath.Dir(path), privateFileRootName)
	info, e := os.Lstat(root)
	if os.IsNotExist(e) {
		if s.PrivateFiles == nil || s.PrivateFiles.Phase == "initializing" {
			return fileCompanionObservation{}, nil
		}
		return failResult()
	}
	if e != nil || s.PrivateFiles == nil {
		return failResult()
	}
	if validatePrivateFilesState(s) != nil {
		return failResult()
	}
	v := s.PrivateFiles
	if v.Phase == "ready" {
		found := false
		for _, j := range s.Jobs {
			if j.ID == v.JobID && j.Operation == fileInitializeOperation && j.Status == "succeeded" && j.Code == "" {
				found = true
			}
		}
		if !found {
			return failResult()
		}
	}
	read, e := OpenPrivateFileInspection(root)
	if e != nil {
		return failResult()
	}
	defer read.Close()
	im, e := read.Load()
	if e != nil {
		return failResult()
	}
	result := fileCompanionObservation{present: true, info: info}
	if !im.Identity.Present {
		if v.Phase != "initializing" {
			return failResult()
		}
		inv, e := read.Scan()
		if e != nil || len(inv.Entries) != 0 || inv.PayloadBytes != 0 {
			return failResult()
		}
		again, e := read.Load()
		if e != nil || again.Identity.Present {
			return failResult()
		}
		inv, e = read.Scan()
		if e != nil || len(inv.Entries) != 0 {
			return failResult()
		}
		result.fingerprint = sha256.Sum256([]byte("initializing-empty"))
	} else {
		inspected, e := inspect(context.Background(), read, v.StoreID)
		if e != nil || v.Phase == "initializing" && !inspected.Empty {
			return failResult()
		}
		result.fingerprint = inspected.Fingerprint
		result.unresolved = inspected.Unresolved
	}
	named, e := os.Lstat(root)
	if e != nil || !os.SameFile(info, named) {
		return failResult()
	}
	if e = read.Close(); e != nil {
		return failResult()
	}
	return result, nil
}
func sameFileCompanion(a, b fileCompanionObservation) bool {
	return a.present == b.present && a.fingerprint == b.fingerprint && a.unresolved == b.unresolved && (!a.present || os.SameFile(a.info, b.info))
}
func aggregateFileCompanion(s StateInspection, c fileCompanionObservation) (StateInspection, error) {
	if c.unresolved < 0 || s.UnresolvedJobs > 10000-c.unresolved {
		return StateInspection{}, fail("recovery_inspection_invalid")
	}
	s.UnresolvedJobs += c.unresolved
	return s, nil
}
