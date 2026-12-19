package cloudstorage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const regionalExportMaxFiles = 8
const regionalExportMaxBytes = 32 << 20

type BrowserArchive struct {
	Data   []byte
	SHA256 string
}

type archiveManifest struct {
	Schema string                `json:"schema"`
	Files  []archiveManifestFile `json:"files"`
}

type archiveManifestFile struct {
	Path   string `json:"path"`
	Name   string `json:"originalName"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func archiveEntryName(i int, original string) string {
	var name strings.Builder
	for _, r := range original {
		if strings.ContainsRune(`<>:"/\|?*`, r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = '_'
		}
		if name.Len()+len(string(r)) > 140 {
			break
		}
		name.WriteRune(r)
	}
	suffix := strings.Trim(name.String(), ". ")
	if suffix == "" {
		suffix = "file"
	}
	// Numbering prevents same-name and case-only collisions, as well as
	// reserved device basenames. No provider value can introduce a path.
	return fmt.Sprintf("%02d-%s", i+1, suffix)
}

// Export keeps the complete batch inside one cancellable browser lease.
// No bytes are returned to the caller until all selected files are verified.
func (c *BrowserConnection) Export(parent context.Context, owner string, selected []Entry) (BrowserArchive, error) {
	return c.exportForBaiduGrant(parent, owner, selected, "")
}

// ExportBaiduDirectoryReviewed pins the complete ZIP to a single original
// directory grant rather than the latest authorization in the owner session.
func (c *BrowserConnection) ExportBaiduDirectoryReviewed(parent context.Context, owner, grant string, selected []Entry) (BrowserArchive, error) {
	if !c.isBaiduDirectoryReview(grant) {
		return BrowserArchive{}, ErrBaiduRecoveryGrant
	}
	return c.exportForBaiduGrant(parent, owner, selected, grant)
}

func (c *BrowserConnection) exportForBaiduGrant(parent context.Context, owner string, selected []Entry, grant string) (BrowserArchive, error) {
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return BrowserArchive{}, ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	ctx, cancel := context.WithTimeout(parent, 75*time.Second)
	defer cancel()
	var archive BrowserArchive
	err := c.runForBaiduGrant(ctx, owner, grant, func(ctx context.Context, r BinaryReader) error {
		var err error
		archive, err = AssembleReadArchive(ctx, r, selected)
		return err
	})
	if err != nil {
		return BrowserArchive{}, err
	}
	return archive, nil
}

// AssembleReadArchive checks exact selected revisions before producing any ZIP bytes.
func AssembleReadArchive(ctx context.Context, r BinaryReader, selected []Entry) (BrowserArchive, error) {
	if len(selected) == 0 || len(selected) > regionalExportMaxFiles {
		return BrowserArchive{}, ErrInvalid
	}
	seen := make(map[string]bool, len(selected))
	var total int64
	for _, item := range selected {
		if !safeName(item.ID) || !safeName(item.Name) || item.Kind != KindBinary || item.Bytes < 0 || item.Bytes > maxBinary ||
			seen[item.ID] || len(item.Version) > 256 {
			return BrowserArchive{}, ErrInvalid
		}
		seen[item.ID] = true
		total += item.Bytes
	}
	if total > regionalExportMaxBytes {
		return BrowserArchive{}, ErrInvalid
	}
	catalog, err := r.List(ctx)
	if errors.Is(err, ErrBaiduGrant) {
		// Preserve explicit authorization loss so the caller can retire
		// exactly this lease, rather than suggesting another ZIP attempt.
		return BrowserArchive{}, err
	}
	if err != nil || catalog.Coverage != AuthorizedSubset {
		return BrowserArchive{}, ErrIncomplete
	}
	found := make(map[string]Entry, len(selected))
	for _, entry := range catalog.Entries {
		if !seen[entry.ID] {
			continue
		}
		if _, duplicate := found[entry.ID]; duplicate {
			return BrowserArchive{}, ErrIncomplete
		}
		found[entry.ID] = entry
	}
	for _, wanted := range selected {
		if found[wanted.ID] != wanted {
			return BrowserArchive{}, ErrScope
		}
	}
	var raw bytes.Buffer
	raw.Grow(int(total) + (64 << 10))
	writer := zip.NewWriter(&raw)
	manifest := archiveManifest{Schema: "happy-cloud-export-v1"}
	for i, wanted := range selected {
		if ctx.Err() != nil {
			return BrowserArchive{}, ErrScope
		}
		file, err := downloadCatalogSelection(ctx, r, wanted)
		if err != nil {
			return BrowserArchive{}, err
		}
		if file.Entry != wanted || int64(len(file.Data)) != wanted.Bytes {
			return BrowserArchive{}, ErrIncomplete
		}
		hash := sha256.Sum256(file.Data)
		digest := hex.EncodeToString(hash[:])
		if digest != file.SHA256 {
			return BrowserArchive{}, ErrIncomplete
		}
		member := archiveEntryName(i, wanted.Name)
		if err := writeArchiveMember(writer, member, file.Data); err != nil {
			return BrowserArchive{}, err
		}
		manifest.Files = append(manifest.Files, archiveManifestFile{member, wanted.Name, wanted.Bytes, digest})
	}
	doc, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BrowserArchive{}, err
	}
	if err = writeArchiveMember(writer, "manifest.json", doc); err != nil {
		return BrowserArchive{}, err
	}
	if err = writer.Close(); err != nil {
		return BrowserArchive{}, err
	}
	if ctx.Err() != nil {
		return BrowserArchive{}, ErrScope
	}
	digest := sha256.Sum256(raw.Bytes())
	return BrowserArchive{Data: raw.Bytes(), SHA256: hex.EncodeToString(digest[:])}, nil
}

func writeArchiveMember(writer *zip.Writer, name string, data []byte) error {
	h := &zip.FileHeader{Name: name, Method: zip.Store}
	h.SetMode(0600)
	w, err := writer.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
