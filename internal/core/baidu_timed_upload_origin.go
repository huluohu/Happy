package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"

	fb "happy.local/happy/internal/filebrowser"
)

// BaiduTimedUploadFile selects the exact native source from the admitted
// scheduler snapshot; browser callers cannot manufacture this in-memory proof.
func (p OneDriveFillSourceProof) BaiduTimedUploadFile(name, digest string, size int) (fb.FolderRecord, fb.Item, bool) {
	for _, file := range p.items {
		if !file.Trashed && file.Name == name && file.SHA256 == digest && file.Bytes == int64(size) {
			return p.folder, file, true
		}
	}
	return fb.FolderRecord{}, fb.Item{}, false
}

// BaiduTimedUploadOrigin hashes the original app and registered source
// custody plus exact directory and file identity. It performs only readonly
// native inspection and intentionally excludes the transient owner session.
func (g *Gateway) BaiduTimedUploadOrigin(ctx context.Context, p Principal, folder fb.FolderRecord, item fb.Item, remote, account, observation string, expected *BaiduScheduleLibrary) ([32]byte, error) {
	refuse := func() ([32]byte, error) { return [32]byte{}, fileError("files_storage_unavailable") }
	if ctx.Err() != nil || !oneDriveLocalFolder.MatchString(folder.ID) || item.Trashed || item.ID == "" || item.Revision == 0 ||
		item.Bytes < 1 || item.Bytes > 16<<20 || remote == "" || account == "" {
		return refuse()
	}
	path := filepath.Dir(g.path)
	root, err := openLocalPrivateInputRoot(path)
	if err != nil {
		return refuse()
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return refuse()
	}
	app, ok := baiduPairDirectoryIdentity(info)
	if !ok {
		return refuse()
	}
	var out [32]byte
	err = g.inspectCurrentEnrolledFolderInput(ctx, p, func(v fb.ReadStorage, a fb.Access, original ownedFolderRegistration, mediaInfo os.FileInfo) error {
		media, ok := baiduPairDirectoryIdentity(mediaInfo)
		scope, actual, e := g.BaiduScheduleScope(a)
		listed, hasObservation := a.(interface{ FolderObservation() string })
		if !ok || e != nil || expected != nil && actual != *expected || observation != "" && (!hasObservation || observation != listed.FolderObservation()) {
			return fileError("files_storage_unavailable")
		}
		f, e := fb.InspectEnrolledFileOrigin(ctx, v, original.FolderBinding, a, folder, item.Name, item.SHA256, item.Bytes)
		if e != nil || len(f.Items) != 1 || f.Items[0] != item || f.Current.ID != folder.ID || f.Current.Parent != folder.Parent || f.Current.Name != folder.Name {
			return fileError("files_storage_unavailable")
		}
		wire, e := json.Marshal([]any{"happy:baidu:timed-original:v1", p.Actor, p.IdentityEpoch, p.AuthVersion, remote, account,
			app, media, original, scope.MountID, scope.Inode, scope.DeviceMajor, scope.DeviceMinor, folder.ID, folder.Parent, folder.Name, item})
		if e != nil {
			return e
		}
		defer clear(wire)
		out = sha256.Sum256(wire)
		return a.Check()
	})
	named, statErr := os.Lstat(path)
	if ctx.Err() != nil || err != nil || statErr != nil || !os.SameFile(info, named) || out == ([32]byte{}) {
		return refuse()
	}
	return out, nil
}
