package main

import (
	"errors"

	filesystem "github.com/go-filesystems/interface"
)

var errSMBWorkbenchReviewDigest = errors.New("smb_workbench_review_digest_mismatch")

// The review adapter deliberately lacks the write-handle extension and
// inherits only mutation refusals, never the scratch mutations.
type smbWorkbenchReview struct {
	smbLocalSnapshot
	workspace *smbScratch
}

func (r *smbWorkbenchReview) Close() error { return r.workspace.Close() }
func (r *smbWorkbenchReview) ListDir(path string) ([]filesystem.DirEntry, error) {
	return r.workspace.ListDir(path)
}
func (r *smbWorkbenchReview) ReadFile(path string) ([]byte, error) {
	return r.workspace.ReadFile(path)
}
func (r *smbWorkbenchReview) Stat(path string) (filesystem.Stat, error) {
	info, err := r.workspace.Stat(path)
	if err != nil {
		return nil, err
	}
	return filesystem.NewStat(info.Mode()&^0222, info.Size(), info.Inode()), nil
}
