package davsource

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
)

const snapshotMaxFiles = 32
const snapshotMaxBytes int64 = 32 << 20

// SnapshotArchiveLimit includes bounded ZIP and manifest overhead.
const SnapshotArchiveLimit = snapshotMaxBytes + 1<<20

var ErrSnapshotIneligible = errors.New("dav_source_snapshot_ineligible")

type davSnapshotFile struct {
	Name   string `json:"name"`
	ETag   string `json:"etag"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type davSnapshotManifest struct {
	Version            int               `json:"version"`
	SourceID           string            `json:"sourceId"`
	Folder             string            `json:"folder"`
	Files              []davSnapshotFile `json:"files"`
	SkippedDirectories int               `json:"skippedDirectories"`
}

type davSnapshotCounter int64

func (s *davSnapshotCounter) Write(data []byte) (int, error) {
	*s += davSnapshotCounter(len(data))
	return len(data), nil
}

// StageSnapshot produces a bounded, version-checked archive. Its caller must
// stage the output privately and recheck authority before publishing any bytes.
func StageSnapshot(ctx context.Context, staged io.Writer, sourceID, folder string,
	check func() error, list func(context.Context) ([]Entry, error),
	read func(context.Context, Entry, int64, io.Writer) error,
) (count, skipped int, fileBytes int64, err error) {
	manifest := davSnapshotManifest{Version: 1, SourceID: sourceID, Folder: folder, Files: []davSnapshotFile{}}
	var total int64
	err = func() error {
		if err := check(); err != nil {
			return err
		}
		first, err := list(ctx)
		if err != nil {
			return err
		}
		files, dirs, err := PlanSnapshot(first)
		if err != nil {
			return err
		}
		manifest.SkippedDirectories = dirs
		zw := zip.NewWriter(staged)
		for _, file := range files {
			if err := check(); err != nil {
				return err
			}
			limit := min(DefaultNativeDownloadLimit, snapshotMaxBytes-total)
			if limit < 1 {
				return ErrSize
			}
			hdr := &zip.FileHeader{Name: "files/" + file.Name, Method: zip.Store}
			hdr.SetMode(0600)
			hdr.Modified = time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)
			entry, err := zw.CreateHeader(hdr)
			if err != nil {
				return ErrResponse
			}
			digest := sha256.New()
			var size davSnapshotCounter
			err = read(ctx, file, limit, io.MultiWriter(entry, digest, &size))
			if err != nil {
				return err
			}
			total += int64(size)
			manifest.Files = append(manifest.Files, davSnapshotFile{file.Name, file.ETag, int64(size), hex.EncodeToString(digest.Sum(nil))})
		}
		if err := check(); err != nil {
			return err
		}
		last, err := list(ctx)
		if err != nil {
			return err
		}
		if !slices.Equal(first, last) {
			return ErrRevisionChanged
		}
		if err := check(); err != nil {
			return err
		}
		hdr := &zip.FileHeader{Name: "manifest.json", Method: zip.Store}
		hdr.SetMode(0600)
		hdr.Modified = time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)
		entry, err := zw.CreateHeader(hdr)
		if err != nil || json.NewEncoder(entry).Encode(manifest) != nil || zw.Close() != nil {
			return ErrResponse
		}
		return nil
	}()
	return len(manifest.Files), manifest.SkippedDirectories, total, err
}

func PlanSnapshot(entries []Entry) (files []Entry, dirs int, err error) {
	names := map[string]bool{}
	fold := cases.Fold()
	for _, e := range entries {
		if e.Directory {
			dirs++
			continue
		}
		// Reject names whose extraction is ambiguous across common platforms,
		// and never rewrite a provider's visible name.
		key := fold.String(norm.NFKC.String(e.Name))
		base, _, _ := strings.Cut(key, ".")
		base = strings.TrimSpace(base)
		device := base == "con" || base == "prn" || base == "aux" || base == "nul" || base == "conin$" || base == "conout$" ||
			len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '0' && base[3] <= '9'
		if len(files) >= snapshotMaxFiles || !StrongETag(e.ETag) || device ||
			e.Name == "" || strings.TrimSpace(e.Name) != e.Name || strings.HasSuffix(e.Name, ".") ||
			strings.ContainsAny(key, "<>:\"|?*/\\") ||
			strings.ContainsFunc(e.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) || names[key] {
			return nil, 0, ErrSnapshotIneligible
		}
		names[key] = true
		files = append(files, e)
	}
	return files, dirs, nil
}
