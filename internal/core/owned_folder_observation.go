package core

import (
	"context"
	"os"

	fb "happy.local/happy/internal/filebrowser"
)

// ObserveEnrolledImportCandidate uses only read-only native custody. It cannot
// recover another upload, run a storage worker, or publish a file.
func (g *Gateway) ObserveEnrolledImportCandidate(ctx context.Context, p Principal, parent, name, checksum string, size int64, review func(fb.FolderListing, fb.Access) (bool, error)) (view fb.FolderListing, err error) {
	return g.observeEnrolledImportCandidate(ctx, p, review, func(storage fb.ReadStorage, a fb.Access, binding fb.FolderBinding, boundReview func(fb.FolderListing) (bool, error)) (fb.FolderListing, error) {
		return fb.InspectEnrolledImportCandidate(ctx, storage, binding, a, parent, name, checksum, size, boundReview)
	})
}

// ObserveEnrolledExactImportCandidate can only read the original local
// object recorded at a scheduled terminal publication attempt.
func (g *Gateway) ObserveEnrolledExactImportCandidate(ctx context.Context, p Principal, parent, checksum string, expected fb.Item, review func(fb.FolderListing, fb.Access) (bool, error)) (fb.FolderListing, error) {
	return g.observeEnrolledImportCandidate(ctx, p, review, func(storage fb.ReadStorage, a fb.Access, binding fb.FolderBinding, boundReview func(fb.FolderListing) (bool, error)) (fb.FolderListing, error) {
		return fb.InspectEnrolledExactImportCandidate(ctx, storage, binding, a, parent, checksum, expected, boundReview)
	})
}

func (g *Gateway) observeEnrolledImportCandidate(ctx context.Context, p Principal, review func(fb.FolderListing, fb.Access) (bool, error), inspect func(fb.ReadStorage, fb.Access, fb.FolderBinding, func(fb.FolderListing) (bool, error)) (fb.FolderListing, error)) (view fb.FolderListing, err error) {
	if review == nil {
		return view, fileError("files_forbidden")
	}
	err = g.inspectCurrentEnrolledFolderInput(ctx, p, func(storage fb.ReadStorage, a fb.Access, registration ownedFolderRegistration, _ os.FileInfo) error {
		var e error
		view, e = inspect(storage, a, registration.FolderBinding, func(list fb.FolderListing) (bool, error) {
			return review(list, a)
		})
		return e
	})
	return view, err
}

func (g *Gateway) inspectCurrentEnrolledFolderInput(ctx context.Context, p Principal, inspect func(fb.ReadStorage, fb.Access, ownedFolderRegistration, os.FileInfo) error) (err error) {
	if ctx.Err() != nil || inspect == nil || !g.enrolledFolderControl.TryLock() {
		return fileError("files_busy")
	}
	defer g.enrolledFolderControl.Unlock()
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return fileError("files_storage_unavailable")
	}
	g.fileBrowserWorkers.Add(1)
	g.mu.Unlock()
	defer g.fileBrowserWorkers.Done()
	native, a, err := g.openEnrolledFolderInputs(ctx, p)
	if err != nil {
		return err
	}
	defer a.Close()
	defer func() {
		if e := native.Close(); e != nil && err == nil {
			err = fileError("files_storage_uncertain")
		}
	}()
	a.storage = native
	if a.Check() != nil || native.checkRoot() != nil {
		return fileError("files_storage_unavailable")
	}
	if err := inspect(&privateFileInspection{storage: native}, a, a.binding, native.info); err != nil {
		return err
	}
	if native.checkRoot() != nil || a.Check() != nil || ctx.Err() != nil {
		return fileError("files_storage_unavailable")
	}
	return nil
}
