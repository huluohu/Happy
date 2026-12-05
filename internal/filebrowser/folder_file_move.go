package filebrowser

import (
	"context"
	"maps"
	"slices"
)

type FolderFileMoveRequest struct {
	From         string `json:"from"`
	To           string `json:"to"`
	FileID       string `json:"fileId"`
	FromRevision uint64 `json:"fromRevision"`
	ToRevision   uint64 `json:"toRevision"`
	FileRevision uint64 `json:"fileRevision"`
	Version      uint64 `json:"version"`
	Generation   uint64 `json:"generation"`
}

func validFolderFileMove(r FolderFileMoveRequest) bool {
	dir := func(id string) bool { return id == dirRoot || validID(id, "d-") }
	stamp := func(v uint64) bool { return v > 0 && v <= r.Version }
	return dir(r.From) && dir(r.To) && r.From != r.To && validID(r.FileID, "f-") &&
		stamp(r.FromRevision) && stamp(r.ToRevision) && stamp(r.FileRevision) &&
		r.Version <= r.Generation && r.Generation <= MaxSafeInteger
}

// MoveFile changes only the placement and revisions, never the payload or
// display name. The exact source, destination, file and scope must still match.
func (f *FolderMedia) MoveFile(a Access, req FolderFileMoveRequest) (Item, error) {
	if err := f.admit(a); err != nil {
		return Item{}, err
	}
	if !validFolderFileMove(req) {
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
	from, to := dirNodeID(req.From), dirNodeID(req.To)
	src, srcOK := n.Nodes[from]
	dst, dstOK := n.Nodes[to]
	i := slices.IndexFunc(d.Records, func(r diskRecord) bool { return r.Item.ID == req.FileID })
	if !srcOK || !dstOK || d.Generation != req.Generation || n.Version != req.Version ||
		src.Rev != req.FromRevision || dst.Rev != req.ToRevision ||
		i < 0 || n.Files[req.FileID] != from || len(d.Stages) != 0 {
		return Item{}, failure("files_conflict")
	}
	item := d.Records[i].Item
	if item.Trashed || item.Revision != req.FileRevision || folderNameHeld(d, n, to, item.Name) {
		return Item{}, failure("files_conflict")
	}
	if d.Generation >= MaxSafeInteger {
		return Item{}, failure("files_capacity")
	}
	next := cloneDisk(*d)
	next.Generation++
	item.Revision++
	next.Records[i].Item = item
	n.Nodes = maps.Clone(n.Nodes)
	src.Rev++
	dst.Rev++
	n.Nodes[from], n.Nodes[to] = src, dst
	n.Files = maps.Clone(n.Files)
	n.Files[item.ID] = to
	n.Version++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return Item{}, err
	}
	return item, nil
}
