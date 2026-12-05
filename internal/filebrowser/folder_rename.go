package filebrowser

import (
	"context"
	"maps"
)

type FolderRenameRequest struct {
	Parent         string `json:"parent"`
	Folder         string `json:"folder"`
	Name           string `json:"name"`
	ParentRevision uint64 `json:"parentRevision"`
	FolderRevision uint64 `json:"folderRevision"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

func validFolderRename(r FolderRenameRequest) bool {
	stamp := func(v uint64) bool { return v > 0 && v <= r.Version }
	return (r.Parent == dirRoot || validID(r.Parent, "d-")) && validID(r.Folder, "d-") &&
		r.Folder != r.Parent && ValidateName(r.Name) == nil &&
		stamp(r.ParentRevision) && stamp(r.FolderRevision) && r.Version <= r.Generation && r.Generation <= MaxSafeInteger
}

// Rename changes only a folder's display name, not its identity or placement.
func (f *FolderMedia) Rename(a Access, req FolderRenameRequest) (FolderRecord, error) {
	if err := f.admit(a); err != nil {
		return FolderRecord{}, err
	}
	if !validFolderRename(req) {
		return FolderRecord{}, invalid()
	}
	s := f.store
	if err := s.begin(); err != nil {
		return FolderRecord{}, err
	}
	defer s.end()
	ctx, stop := context.WithTimeout(a.Context(), ControlTimeout)
	defer stop()
	if err := s.acquire(ctx, true); err != nil {
		return FolderRecord{}, err
	}
	defer s.release()
	if ctx.Err() != nil || a.Check() != nil {
		return FolderRecord{}, failure("files_forbidden")
	}
	d, n, err := f.snapshot()
	if err != nil {
		return FolderRecord{}, err
	}
	parentID, id := dirNodeID(req.Parent), dirNodeID(req.Folder)
	parent, parentOK := n.Nodes[parentID]
	folder, folderOK := n.Nodes[id]
	if !parentOK || !folderOK || folder.Parent != parentID ||
		parent.Rev != req.ParentRevision || folder.Rev != req.FolderRevision ||
		n.Version != req.Version || d.Generation != req.Generation || len(d.Stages) != 0 ||
		folder.Name == req.Name || folderNameHeldExceptEntry(d, n, parentID, req.Name, "", id) {
		return FolderRecord{}, failure("files_conflict")
	}
	if d.Generation >= MaxSafeInteger {
		return FolderRecord{}, failure("files_capacity")
	}
	n.Nodes = maps.Clone(n.Nodes)
	parent.Rev++
	folder.Rev++
	folder.Name = req.Name
	n.Nodes[parentID], n.Nodes[id] = parent, folder
	n.Version++
	n.FolderRenames++
	next := *d
	next.Generation++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return FolderRecord{}, err
	}
	return folderRecord(id, folder), nil
}
