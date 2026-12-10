package core

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
)

const folderDLNAMaxSelections = 16
const folderDLNAMaxBytes = 8 * filebrowser.MaxFileBytes

var errDLNAFolderChanged = errors.New("dlna_folder_changed")

type DLNAFolderView struct {
	Version      uint64                     `json:"version"`
	Generation   uint64                     `json:"generation"`
	Current      filebrowser.FolderRecord   `json:"current"`
	Children     []filebrowser.FolderRecord `json:"children"`
	Items        []filebrowser.Item         `json:"items"`
	Excluded     int                        `json:"excluded"`
	OverLimit    bool                       `json:"overLimit"`
	MountedMedia string                     `json:"mountedMedia,omitempty"`
}

func fileDLNASelectionLimit(folder string) int {
	if folder != "" {
		return folderDLNAMaxSelections
	}
	return fileDLNAMaxSelections
}

func validDLNAFolderID(id string) bool {
	return len(id) == 34 && strings.HasPrefix(id, "d-") && validWOLHex(id[2:], 32)
}

var dlnaFolderMIMEs = map[string]string{
	".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".flac": "audio/flac", ".wav": "audio/wav", ".ogg": "audio/ogg",
	".mp4": "video/mp4", ".mpeg": "video/mpeg", ".webm": "video/webm",
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
}

func dlnaFolderMIME(name string) string {
	if strings.LastIndexByte(name, '.') <= 0 {
		return ""
	}
	return dlnaFolderMIMEs[strings.ToLower(path.Ext(name))]
}

func dlnaFolderView(list filebrowser.FolderListing) DLNAFolderView {
	out := DLNAFolderView{Version: list.Version, Generation: list.Generation, Current: list.Current, Children: list.Children, Items: []filebrowser.Item{}, MountedMedia: list.MountedMedia}
	var size int64
	for _, item := range list.Items {
		if item.Trashed || dlnaFolderMIME(item.Name) == "" {
			out.Excluded++
			continue
		}
		out.Items = append(out.Items, item)
		size += item.Bytes
	}
	out.OverLimit = len(out.Items) > folderDLNAMaxSelections || size > folderDLNAMaxBytes
	return out
}

func (g *Gateway) DLNAFolder(ctx context.Context, p Principal, id string) (DLNAFolderView, error) {
	if ctx == nil || id != "root" && !validDLNAFolderID(id) {
		return DLNAFolderView{}, fail("dlna_invalid")
	}
	g.mu.Lock()
	err := g.dlnaOwnerLocked(p, false)
	g.mu.Unlock()
	if err != nil {
		return DLNAFolderView{}, err
	}
	var out DLNAFolderView
	err = g.WithEnrolledFolderMedia(ctx, p, func(media *filebrowser.FolderMedia, a filebrowser.Access) error {
		list, err := media.List(a, id)
		if err != nil {
			return err
		}
		out = dlnaFolderView(list)
		return nil
	})
	if err != nil {
		return DLNAFolderView{}, err
	}
	return out, nil
}

// Re-evaluate the exact eligible direct children. Never extend the approved
// immutable snapshot on publication or follow additions after activation.
func dlnaExactFolder(media *filebrowser.FolderMedia, a filebrowser.Access, selected []DLNASelection) ([]filebrowser.Item, error) {
	folder := selected[0].FolderID
	list, err := media.List(a, folder)
	if err != nil {
		if filebrowser.ErrorCode(err) == "files_not_found" {
			return nil, errDLNAFolderChanged
		}
		return nil, err
	}
	view := dlnaFolderView(list)
	if view.OverLimit || len(view.Items) != len(selected) {
		return nil, errDLNAFolderChanged
	}
	for _, item := range view.Items {
		if !slices.Contains(selected, DLNASelection{FolderID: folder, FileID: item.ID, Revision: item.Revision,
			SHA256: item.SHA256, Title: item.Name, MIME: dlnaFolderMIME(item.Name)}) {
			return nil, errDLNAFolderChanged
		}
	}
	return view.Items, nil
}

// Explicit member mode never inherits the full-folder permission. The parent
// revision binds that chosen roster, and only requested direct rows are copied.
func dlnaExactMountedMembers(list filebrowser.FolderListing, selected []DLNASelection, scope *DLNAFolderScope) ([]filebrowser.Item, error) {
	if scope == nil || !validDLNASelections(selected) || !validDLNAFolderScope(scope, selected) ||
		list.MountedMedia != filebrowser.MountedFolderMediaProfile || list.Current.ID != scope.FolderID ||
		list.Current.Revision != scope.FolderRevision {
		return nil, errDLNAFolderChanged
	}
	direct := dlnaFolderView(list)
	found := make(map[string]filebrowser.Item, len(direct.Items))
	for _, item := range direct.Items {
		if _, duplicate := found[item.ID]; duplicate {
			return nil, errDLNAFolderChanged
		}
		found[item.ID] = item
	}
	items := make([]filebrowser.Item, 0, len(selected))
	var total int64
	for _, sel := range selected {
		item, ok := found[sel.FileID]
		if !ok || sel.Revision != item.Revision || sel.SHA256 != item.SHA256 || sel.Title != item.Name ||
			sel.MIME != dlnaFolderMIME(item.Name) {
			return nil, errDLNAFolderChanged
		}
		if item.Bytes < 0 || item.Bytes > folderDLNAMaxBytes-total {
			return nil, fail("dlna_resources_invalid")
		}
		total += item.Bytes
		items = append(items, item)
	}
	return items, nil
}

// DiskSnapshot enumerates its internal map in arbitrary order. Only the new
// exact-members agreement orders reviewed resources by the explicit request;
// legacy resource serialization and digest bytes stay unchanged.
func dlnaOrderExactMemberResources(selected []DLNASelection, resources []dlnaservice.Resource) ([]dlnaservice.Resource, error) {
	byID := make(map[string]dlnaservice.Resource, len(resources))
	for _, r := range resources {
		if _, duplicate := byID[r.ID]; duplicate {
			return nil, fail("dlna_resources_invalid")
		}
		byID[r.ID] = r
	}
	if len(byID) != len(selected) {
		return nil, fail("dlna_resources_invalid")
	}
	out := make([]dlnaservice.Resource, 0, len(selected))
	for _, selection := range selected {
		row, ok := byID[selection.FileID]
		if !ok {
			return nil, fail("dlna_resources_invalid")
		}
		out = append(out, row)
	}
	if !validDLNAExactMemberResources(selected, out) {
		return nil, fail("dlna_resources_invalid")
	}
	return out, nil
}

func validDLNAExactMemberResources(selected []DLNASelection, resources []dlnaservice.Resource) bool {
	if len(selected) == 0 || len(selected) != len(resources) {
		return false
	}
	var total int64
	for i, sel := range selected {
		r := resources[i]
		if r.ID != sel.FileID || r.Version != sel.SHA256 || r.ETag != sel.SHA256 ||
			r.Title != sel.Title || r.MIME != sel.MIME || sel.MIME != dlnaFolderMIME(sel.Title) ||
			r.Size < 0 || r.Size > filebrowser.MaxMountedFolderMediaBytes || r.Size > folderDLNAMaxBytes-total ||
			(r.Size > filebrowser.MaxFileBytes && r.MIME != "audio/wav" && r.MIME != "video/mp4") {
			return false
		}
		total += r.Size
	}
	return true
}

func dlnaExactMemberResources(items []filebrowser.Item, resources []dlnaservice.Resource) bool {
	if len(items) == 0 || len(items) != len(resources) {
		return false
	}
	for i, item := range items {
		r := resources[i]
		if r.ID != item.ID || r.Version != item.SHA256 || r.ETag != item.SHA256 ||
			r.Size != item.Bytes || r.Title != item.Name || r.MIME != dlnaFolderMIME(item.Name) {
			return false
		}
	}
	return true
}

func dlnaReadFolderSelection(media *filebrowser.FolderMedia, a filebrowser.Access, selected []DLNASelection, scope *DLNAFolderScope) ([]filebrowser.Item, error) {
	if scope == nil {
		return dlnaExactFolder(media, a, selected)
	}
	list, err := media.List(a, scope.FolderID)
	if err != nil {
		if filebrowser.ErrorCode(err) == "files_not_found" {
			return nil, errDLNAFolderChanged
		}
		return nil, err
	}
	return dlnaExactMountedMembers(list, selected, scope)
}

func (g *Gateway) prepareDLNAFolder(ctx context.Context, p Principal, selected []DLNASelection, scope *DLNAFolderScope, shareID string) (dlnaPreparedCopy, error) {
	var result dlnaPreparedCopy
	err := g.WithEnrolledFolderMedia(ctx, p, func(media *filebrowser.FolderMedia, a filebrowser.Access) error {
		items, err := dlnaReadFolderSelection(media, a, selected, scope)
		if err != nil {
			return err
		}
		lookup := make(map[string]filebrowser.Item, len(items))
		for _, item := range items {
			lookup[item.ID] = item
		}
		folder, ok := a.(*enrolledFolderAccess)
		if !ok {
			return fileError("files_forbidden")
		}
		spool, err := openDLNAMountedSpool(folder)
		if err != nil {
			return err
		}
		if spool != nil {
			defer spool.close()
			result.mount = spool.identity()
		}
		if scope != nil && (spool == nil || spool.sharesAppDevice()) {
			return fail("dlna_media_space_unavailable")
		}
		result.snapshot, err = g.importDLNAOwned(ctx, selected, shareID, spool, func(sel DLNASelection) (filebrowser.Item, error) {
			return lookup[sel.FileID], nil
		}, func(req filebrowser.DownloadRequest) (*filebrowser.Download, error) {
			return media.PrepareReadFile(a, selected[0].FolderID, req)
		})
		return err
	})
	if err != nil && result.snapshot != nil {
		result.snapshot.Close()
		result = dlnaPreparedCopy{}
	}
	return result, err
}
