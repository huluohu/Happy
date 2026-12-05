package davsource

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type snapshotDirectory struct {
	folder  []string
	entries []Entry
}

type treeSnapshotManifest struct {
	Version     int               `json:"version"`
	SourceID    string            `json:"sourceId"`
	Folder      string            `json:"folder"`
	Directories []string          `json:"directories"`
	Files       []davSnapshotFile `json:"files"`
}

// StageTreeSnapshot is read-only. It enumerates and checks a bounded tree,
// reads only strongly versioned files, then rechecks every listing before the
// caller may publish. A private stage is mandatory, even when it is in memory.
// Each callback path is relative to the operator's selected starting folder.
func StageTreeSnapshot(ctx context.Context, staged io.Writer, sourceID, folder string,
	check func() error, list func(context.Context, []string) ([]Entry, error),
	fetch func(context.Context, []string, Entry, int64, io.Writer) error,
) (int, int, int64, error) {
	if ctx == nil || staged == nil || check == nil || list == nil || fetch == nil || sourceID == "" {
		return 0, 0, 0, ErrInput
	}
	valid := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return check()
	}
	readList := func(p []string) ([]Entry, error) {
		if err := valid(); err != nil {
			return nil, err
		}
		entries, err := list(ctx, slices.Clone(p))
		if err != nil {
			return nil, err
		}
		if len(entries) > maxTreeDirs+snapshotMaxFiles {
			return nil, ErrSnapshotIneligible
		}
		return orderedDAVEntries(entries), nil
	}
	manifest := treeSnapshotManifest{Version: 2, SourceID: sourceID, Folder: folder, Directories: []string{}, Files: []davSnapshotFile{}}
	jobs := []snapshotDirectory{{}}
	fold := cases.Fold()
	files := 0
	for i := 0; i < len(jobs); i++ {
		p := jobs[i].folder
		entries, err := readList(p)
		if err != nil {
			return 0, 0, 0, err
		}
		jobs[i].entries = entries
		seen := map[string]bool{}
		for _, e := range entries {
			path := syncTreePath(p, e.Name)
			k := fold.String(norm.NFKC.String(e.Name))
			if seen[k] || !treeSyncName(e) || len(path) > maxTreePath {
				return 0, 0, 0, ErrSnapshotIneligible
			}
			seen[k] = true
			if e.Directory {
				if len(p) >= maxTreeDepth || len(jobs) > maxTreeDirs {
					return 0, 0, 0, ErrSnapshotIneligible
				}
				jobs = append(jobs, snapshotDirectory{folder: append(slices.Clone(p), e.Name)})
				manifest.Directories = append(manifest.Directories, path)
			} else {
				files++
				if files > snapshotMaxFiles || !StrongETag(e.ETag) {
					return 0, 0, 0, ErrSnapshotIneligible
				}
			}
		}
	}
	archive := zip.NewWriter(staged)
	component := func(name string, isDir bool) (io.Writer, error) {
		h := &zip.FileHeader{Name: name, Method: zip.Store, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		if isDir {
			h.SetMode(os.ModeDir | 0700)
		} else {
			h.SetMode(0600)
		}
		return archive.CreateHeader(h)
	}
	for _, p := range manifest.Directories {
		if err := valid(); err != nil {
			return 0, 0, 0, err
		}
		if _, err := component("files/"+p+"/", true); err != nil {
			return 0, 0, 0, ErrResponse
		}
	}
	var total int64
	for _, dir := range jobs {
		for _, entry := range dir.entries {
			if entry.Directory {
				continue
			}
			if err := valid(); err != nil {
				return 0, 0, 0, err
			}
			limit := min(DefaultNativeDownloadLimit, snapshotMaxBytes-total)
			if limit <= 0 {
				return 0, 0, 0, ErrSize
			}
			name := syncTreePath(dir.folder, entry.Name)
			w, err := component("files/"+name, false)
			if err != nil {
				return 0, 0, 0, ErrResponse
			}
			digest := sha256.New()
			var sizes davSnapshotCounter
			if err = fetch(ctx, slices.Clone(dir.folder), entry, limit, io.MultiWriter(w, digest, &sizes)); err != nil {
				return 0, 0, 0, err
			}
			if int64(sizes) > limit {
				return 0, 0, 0, ErrSize
			}
			total += int64(sizes)
			manifest.Files = append(manifest.Files, davSnapshotFile{name, entry.ETag, int64(sizes), hex.EncodeToString(digest.Sum(nil))})
		}
	}
	// Recompare even empty folder listings; disappearing directories, added
	// children, and changed validators all invalidate the staged ZIP.
	for _, dir := range jobs {
		latest, err := readList(dir.folder)
		if err != nil {
			return 0, 0, 0, err
		}
		if !slices.Equal(latest, dir.entries) {
			return 0, 0, 0, ErrRevisionChanged
		}
	}
	if err := valid(); err != nil {
		return 0, 0, 0, err
	}
	w, err := component("manifest.json", false)
	if err != nil || json.NewEncoder(w).Encode(manifest) != nil || archive.Close() != nil {
		return 0, 0, 0, ErrResponse
	}
	if err := valid(); err != nil {
		return 0, 0, 0, err
	}
	return len(manifest.Files), len(manifest.Directories), total, nil
}
