package core

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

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

func (g *Gateway) prepareDLNAFolder(ctx context.Context, p Principal, selected []DLNASelection, shareID string) (dlnaPreparedCopy, error) {
	var result dlnaPreparedCopy
	err := g.WithEnrolledFolderMedia(ctx, p, func(media *filebrowser.FolderMedia, a filebrowser.Access) error {
		items, err := dlnaExactFolder(media, a, selected)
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
