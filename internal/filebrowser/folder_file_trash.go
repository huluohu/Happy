package filebrowser

import (
	"context"
	"maps"
	"slices"
)

type FolderFileTrashRequest struct {
	Parent         string `json:"parent"`
	FileID         string `json:"fileId"`
	ParentRevision uint64 `json:"parentRevision"`
	FileRevision   uint64 `json:"fileRevision"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

func validFolderFileTrash(r FolderFileTrashRequest) bool {
	stamp := func(v uint64) bool { return v > 0 && v <= r.Version }
	return (r.Parent == dirRoot || validID(r.Parent, "d-")) && validID(r.FileID, "f-") &&
		stamp(r.ParentRevision) && stamp(r.FileRevision) &&
		r.Version <= r.Generation && r.Generation <= MaxSafeInteger
}

// SetFileTrashed changes visibility without removing the payload or releasing its name.
func (f *FolderMedia) SetFileTrashed(a Access, req FolderFileTrashRequest, trashed bool) (Item, error) {
	if err := f.admit(a); err != nil {
		return Item{}, err
	}
	if !validFolderFileTrash(req) {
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
	if item.Revision != req.FileRevision || item.Trashed == trashed {
		return Item{}, failure("files_conflict")
	}
	if d.Generation >= MaxSafeInteger {
		return Item{}, failure("files_capacity")
	}
	next := cloneDisk(*d)
	next.Generation++
	item.Trashed = trashed
	item.Revision++
	next.Records[i].Item = item
	n.Nodes = maps.Clone(n.Nodes)
	folder.Rev++
	n.Nodes[parent] = folder
	n.Version++
	n.FileTrashOps++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return Item{}, err
	}
	return item, nil
}
