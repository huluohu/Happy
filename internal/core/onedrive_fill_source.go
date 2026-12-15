package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"

	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/onedrive"
)

const maxOneDriveLocalFillCount = 8
const maxOneDriveLocalFillBytes = 32 << 20
const maxOneDriveLocalFile = 16 << 20

var oneDriveLocalFolder = regexp.MustCompile(`^(root|d-[a-f0-9]{32})$`)

// OneDriveFillSourceProof is an opaque, server-owned folder snapshot. It
// contains no path, credentials or file bytes and is never decoded from UI.
type OneDriveFillSourceProof struct {
	folder fb.FolderRecord
	items  []fb.Item
}

func (p OneDriveFillSourceProof) Parent() string { return p.folder.Parent }

func (p OneDriveFillSourceProof) Name() string {
	if p.folder.Name == "" {
		return p.folder.ID
	}
	return p.folder.Name
}

type oneDriveBoundBuffer struct {
	bytes.Buffer
	max int
}

func (b *oneDriveBoundBuffer) Write(data []byte) (int, error) {
	if len(data) > b.max-b.Len() {
		return 0, fileError("files_storage_uncertain")
	}
	return b.Buffer.Write(data)
}

func oneDriveFolderEvidence(v *fb.FolderMedia, a fb.Access, id string) (OneDriveFillSourceProof, error) {
	dir, e := v.List(a, id)
	if e != nil {
		return OneDriveFillSourceProof{}, e
	}
	items, e := v.Files(a, id)
	if e != nil {
		return OneDriveFillSourceProof{}, e
	}
	if a.Check() != nil || dir.Current.ID != id {
		return OneDriveFillSourceProof{}, fileError("files_forbidden")
	}
	return OneDriveFillSourceProof{folder: dir.Current, items: items}, nil
}
func oneDriveSameEvidence(want, now OneDriveFillSourceProof) bool {
	return now.folder == want.folder && slices.Equal(now.items, want.items)
}

// SnapshotOneDriveFillSource reads a capped list of direct, active files
// through the existing enrolled Files session and custody mechanism.
func (g *Gateway) SnapshotOneDriveFillSource(ctx context.Context, p Principal, id string) (OneDriveFillSourceProof, []onedrive.FillSourceFile, error) {
	return g.snapshotCloudFillSource(ctx, p, id, 1, maxOneDriveLocalFillCount, maxOneDriveLocalFillBytes, nil)
}

// A Baidu scheduler supplies its original admission check. Invoke it only
// inside the same open volume callback as the read or send authorization;
// a separate path probe could observe a different mount.
type baiduUploadPlacementCheck func(MountedFolderMediaReviewScope, BaiduScheduleLibrary, error) error

// An empty folder is a valid no-op during a schedule. Other over-limit
// snapshots must never result in a partial, undisclosed source selection.
func (g *Gateway) SnapshotBaiduScheduledUploadSource(ctx context.Context, p Principal, id string, check baiduUploadPlacementCheck) (OneDriveFillSourceProof, []onedrive.FillSourceFile, error) {
	if check == nil {
		return OneDriveFillSourceProof{}, nil, fileError("files_storage_unavailable")
	}
	return g.snapshotCloudFillSource(ctx, p, id, 0, 4, 16<<20, check)
}

func (g *Gateway) SnapshotCappedScheduledUploadSource(ctx context.Context, p Principal, id string) (OneDriveFillSourceProof, []onedrive.FillSourceFile, error) {
	return g.snapshotCloudFillSource(ctx, p, id, 0, 4, 16<<20, nil)
}

func (g *Gateway) snapshotCloudFillSource(ctx context.Context, p Principal, id string, least, most int, maxBytes int64, check baiduUploadPlacementCheck) (proof OneDriveFillSourceProof, files []onedrive.FillSourceFile, err error) {
	if ctx == nil || !oneDriveLocalFolder.MatchString(id) {
		return OneDriveFillSourceProof{}, nil, fileError("files_invalid")
	}
	err = g.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
		if check != nil {
			if e := check(g.BaiduScheduleScope(a)); e != nil {
				return e
			}
		}
		var e error
		proof, e = oneDriveFolderEvidence(v, a, id)
		if e != nil {
			return e
		}
		if len(proof.items) < least || len(proof.items) > most {
			return fileError("files_fill_limit")
		}
		total := int64(0)
		for _, item := range proof.items {
			if item.Trashed || item.Bytes < 1 || item.Bytes > maxOneDriveLocalFile {
				return fileError("files_fill_limit")
			}
			total += item.Bytes
			if total > maxBytes {
				return fileError("files_fill_limit")
			}
		}
		for _, item := range proof.items {
			req := fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}
			d, e := v.PrepareReadFile(a, id, req)
			if e != nil {
				return e
			}
			out := &oneDriveBoundBuffer{max: int(item.Bytes)}
			n, e := d.WriteTo(out)
			closeErr := d.Close()
			digest := sha256.Sum256(out.Bytes())
			if e != nil || closeErr != nil || ctx.Err() != nil || a.Check() != nil || n != item.Bytes || out.Len() != int(item.Bytes) || hex.EncodeToString(digest[:]) != item.SHA256 {
				clear(out.Bytes())
				return fileError("files_storage_uncertain")
			}
			files = append(files, onedrive.FillSourceFile{Name: item.Name, Data: out.Bytes()})
		}
		if check != nil {
			if e := check(g.BaiduScheduleScope(a)); e != nil {
				return e
			}
		}
		final, e := oneDriveFolderEvidence(v, a, id)
		if e != nil {
			return e
		}
		if !oneDriveSameEvidence(proof, final) {
			return fileError("files_fill_changed")
		}
		return nil
	})
	if err != nil {
		for _, v := range files {
			clear(v.Data)
		}
		return OneDriveFillSourceProof{}, nil, err
	}
	return
}

func (g *Gateway) VerifyOneDriveFillSource(ctx context.Context, p Principal, proof OneDriveFillSourceProof) error {
	return g.verifyCloudFillSource(ctx, p, proof, nil)
}

func (g *Gateway) VerifyBaiduScheduledUploadSource(ctx context.Context, p Principal, proof OneDriveFillSourceProof, check baiduUploadPlacementCheck) error {
	if check == nil {
		return fileError("files_storage_unavailable")
	}
	return g.verifyCloudFillSource(ctx, p, proof, check)
}

func (g *Gateway) verifyCloudFillSource(ctx context.Context, p Principal, proof OneDriveFillSourceProof, check baiduUploadPlacementCheck) error {
	if ctx == nil || !oneDriveLocalFolder.MatchString(proof.folder.ID) || len(proof.items) < 1 || len(proof.items) > maxOneDriveLocalFillCount {
		return fileError("files_invalid")
	}
	return g.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
		if check != nil {
			if e := check(g.BaiduScheduleScope(a)); e != nil {
				return e
			}
		}
		now, e := oneDriveFolderEvidence(v, a, proof.folder.ID)
		if e != nil {
			return e
		}
		if !oneDriveSameEvidence(proof, now) {
			return fileError("files_fill_changed")
		}
		return nil
	})
}
