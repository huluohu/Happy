package filebrowser

import (
	"context"
	"maps"
	"slices"
)

type FolderFileRenameRequest struct {
	Parent         string `json:"parent"`
	FileID         string `json:"fileId"`
	Name           string `json:"name"`
	ParentRevision uint64 `json:"parentRevision"`
	FileRevision   uint64 `json:"fileRevision"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

func validFolderFileRename(r FolderFileRenameRequest) bool {
	stamp := func(v uint64) bool { return v > 0 && v <= r.Version }
	return (r.Parent == dirRoot || validID(r.Parent, "d-")) && validID(r.FileID, "f-") &&
		ValidateName(r.Name) == nil && stamp(r.ParentRevision) && stamp(r.FileRevision) &&
		r.Version <= r.Generation && r.Generation <= MaxSafeInteger
}

// RenameFile changes a display name only in the exact, still-current parent.
func (f *FolderMedia) RenameFile(a Access, req FolderFileRenameRequest) (Item, error) {
	if err := f.admit(a); err != nil {
		return Item{}, err
	}
	if !validFolderFileRename(req) {
		return Item{}, invalid()
	}
	s := f.store
	if err := s.begin(); err != nil {
		return Item{}, err
	}
	defer s.end()
	ctx, cancel := context.WithTimeout(a.Context(), ControlTimeout)
	defer cancel()
	if err := s.acquire(ctx, true); err != nil {
		return Item{}, err
	}
	defer s.release()
	d, n, err := f.snapshot()
	if err != nil {
		return Item{}, err
	}
	parent := dirNodeID(req.Parent)
	folder, exists := n.Nodes[parent]
	i := slices.IndexFunc(d.Records, func(r diskRecord) bool { return r.Item.ID == req.FileID })
	if !exists || d.Generation != req.Generation || n.Version != req.Version || folder.Rev != req.ParentRevision ||
		i < 0 || n.Files[req.FileID] != parent || len(d.Stages) != 0 {
		return Item{}, failure("files_conflict")
	}
	item := d.Records[i].Item
	if item.Trashed || item.Revision != req.FileRevision || item.Name == req.Name || folderNameHeldExcept(d, n, parent, req.Name, item.ID) {
		return Item{}, failure("files_conflict")
	}
	if d.Generation >= MaxSafeInteger {
		return Item{}, failure("files_capacity")
	}
	next := cloneDisk(*d)
	next.Generation++
	item.Name = req.Name
	item.Revision++
	next.Records[i].Item = item
	n.Nodes = maps.Clone(n.Nodes)
	folder.Rev++
	n.Nodes[parent] = folder
	n.Version++
	n.FileRenames++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return Item{}, err
	}
	return item, nil
}
