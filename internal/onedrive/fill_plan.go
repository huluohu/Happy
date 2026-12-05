package onedrive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	FillCreate        = "create-missing"
	FillSkipIdentical = "skip-identical"
	FillConflict      = "conflict"
	maxFillFiles      = 8
	maxFillTotal      = 32 << 20
)

var ErrFillSource = errors.New("invalid or ambiguous source files for OneDrive fill")

type FillSourceFile struct {
	Name string
	Data []byte
}
type FillItem struct {
	Name     string `json:"name"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	Decision string `json:"decision"`
}
type FillPlan struct {
	DestinationName string     `json:"destinationName"`
	Items           []FillItem `json:"items"`
}

func fillName(name string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(name)))
}

// PrepareOneWayFill is strictly read-only. A create item means “apparently
// absent in this review”; it is not write authority. An executor must take a
// separate owner approval, verify the local hash and scope again, and use the
// create-only collision rule and durable per-destination journal.
func (c *Client) PrepareOneWayFill(ctx context.Context, folder string, files []FillSourceFile) (FillPlan, error) {
	if ctx == nil || !idPattern.MatchString(folder) || len(files) < 1 || len(files) > maxFillFiles {
		return FillPlan{}, ErrFillSource
	}
	hashes := make([][32]byte, len(files))
	names := make([]string, len(files))
	total := 0
	local := make(map[string]bool, len(files))
	for n, file := range files {
		if !validNewName(file.Name) || len(file.Data) < 1 || len(file.Data) > maxDownloadBytes {
			return FillPlan{}, ErrFillSource
		}
		name := fillName(file.Name)
		if local[name] {
			return FillPlan{}, ErrFillSource
		}
		total += len(file.Data)
		if total > maxFillTotal {
			return FillPlan{}, ErrFillSource
		}
		local[name] = true
		names[n] = name
		hashes[n] = sha256.Sum256(file.Data)
	}
	dest, e := c.beneath(ctx, folder)
	if e != nil {
		return FillPlan{}, e
	}
	if dest.Folder == nil {
		return FillPlan{}, ErrOutsideFolder
	}
	blocked := map[string]bool{}
	rows, e := c.listDirect(ctx, folder, blocked)
	if e != nil {
		return FillPlan{}, e
	}
	remote := make(map[string]Entry, len(rows))
	for _, row := range rows {
		name := fillName(row.Name)
		if _, already := remote[name]; already {
			blocked[name] = true
		}
		remote[name] = row
	}
	plan := FillPlan{DestinationName: dest.Name, Items: make([]FillItem, 0, len(files))}
	for n, file := range files {
		row := FillItem{Name: file.Name, Bytes: len(file.Data), SHA256: hex.EncodeToString(hashes[n][:]), Decision: FillCreate}
		old, exists := remote[names[n]]
		switch {
		case blocked[names[n]]:
			row.Decision = FillConflict
		case exists:
			row.Decision = FillConflict
			if !old.Folder && old.Size == int64(len(file.Data)) {
				meta, e := c.beneath(ctx, old.ID)
				if e != nil {
					return FillPlan{}, e
				}
				if meta.Parent.ID != folder || fillName(meta.Name) != names[n] || meta.File == nil || meta.ETag == "" {
					return FillPlan{}, ErrChanged
				}
				got, e := c.Download(ctx, old.ID)
				if e != nil {
					return FillPlan{}, e
				}
				live, e := c.beneath(ctx, old.ID)
				if e != nil {
					return FillPlan{}, e
				}
				if live.Parent.ID != folder || live.ETag != meta.ETag || live.Name != meta.Name || live.File == nil {
					return FillPlan{}, ErrChanged
				}
				if sha256.Sum256(got.Bytes) == hashes[n] {
					row.Decision = FillSkipIdentical
				}
			}
		}
		plan.Items = append(plan.Items, row)
	}
	after, e := c.beneath(ctx, folder)
	if e != nil {
		return FillPlan{}, e
	}
	if after.Folder == nil || after.ETag != dest.ETag || after.Name != dest.Name {
		return FillPlan{}, ErrChanged
	}
	return plan, nil
}
