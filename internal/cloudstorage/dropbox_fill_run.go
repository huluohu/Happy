package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

type DropboxLocalFillFile = dropboxLocalFillFile

type DropboxFillRow struct {
	Name         string `json:"name"`
	ExistingName string `json:"existingName,omitempty"`
	Result       string `json:"result"`
	Size         int    `json:"size"`
	SHA256       string `json:"sha256"`
}
type DropboxFillReview struct {
	ID          string           `json:"id"`
	Source      string           `json:"source"`
	Destination string           `json:"destination"`
	Rows        []DropboxFillRow `json:"rows"`
}
type dropboxFillDraft struct {
	folderID         string
	files            []DropboxLocalFillFile
	rows             []DropboxFillRow
	source, reviewID string
	expires          time.Time
	check            func(context.Context) error
}
type dropboxAttemptFence interface {
	reserve(dropboxAccountGrant, dropboxAccountGrant, string, string, []byte, time.Time) error
}

func (p *dropboxFillDraft) erase() {
	if p == nil {
		return
	}
	for _, f := range p.files {
		clear(f.Bytes)
	}
}
func (c *DropboxCatalog) checkDropboxFolder(ctx context.Context) (string, error) {
	r, e := c.post(ctx, c.api, "/2/files/get_metadata", map[string]any{"path": c.folder, "include_deleted": false}, false)
	if e != nil {
		return "", e
	}
	var item dropboxMeta
	if e = readJSON(r, &item); e != nil || item.Tag != "folder" || !dropboxID.MatchString(item.ID) || item.Path != c.folder {
		return "", ErrScope
	}
	return item.ID, nil
}
func (c *DropboxCatalog) prepareDropboxFill(ctx context.Context, source string, files []DropboxLocalFillFile, check func(context.Context) error) (*dropboxFillDraft, error) {
	if check == nil || check(ctx) != nil || !safeName(source) {
		return nil, ErrScope
	}
	scope, e := c.checkDropboxFolder(ctx)
	if e != nil {
		return nil, e
	}
	result, e := c.previewDropboxFill(ctx, files)
	if e != nil {
		return nil, e
	}
	if next, e := c.checkDropboxFolder(ctx); e != nil || next != scope || check(ctx) != nil {
		return nil, ErrScope
	}
	plan := &dropboxFillDraft{folderID: scope, source: source, check: check}
	for i, item := range files {
		data := bytes.Clone(item.Bytes)
		sum := sha256.Sum256(data)
		plan.files = append(plan.files, DropboxLocalFillFile{item.Name, data})
		plan.rows = append(plan.rows, DropboxFillRow{item.Name, result[i].ExistingName, result[i].Result, len(data), hex.EncodeToString(sum[:])})
	}
	return plan, nil
}
func (c *DropboxCatalog) executeDropboxFill(ctx context.Context, p *dropboxFillDraft, read, writer dropboxAccountGrant, fence dropboxAttemptFence, check func(context.Context) error, clock func() time.Time) ([]DropboxFillRow, error) {
	permitted := func() bool {
		return ctx.Err() == nil && check != nil && check(ctx) == nil && validDropboxWritePair(read, writer, clock()) && c.token == read.token
	}
	if p == nil || fence == nil || !permitted() {
		return nil, ErrScope
	}
	if scope, e := c.checkDropboxFolder(ctx); e != nil || scope != p.folderID {
		return nil, ErrScope
	}
	fresh, e := c.previewDropboxFill(ctx, p.files)
	if e != nil || !permitted() {
		return nil, ErrIncomplete
	}
	out := append([]DropboxFillRow(nil), p.rows...)
	stop := false
	for i := range out {
		was := out[i].Result
		row := &out[i]
		row.ExistingName = fresh[i].ExistingName
		if fresh[i].Result != dropboxFillCreateCandidate {
			row.Result = fresh[i].Result
			continue
		}
		row.Result = "not-applied"
		if was != dropboxFillCreateCandidate || stop {
			continue
		}
		if scope, e := c.checkDropboxFolder(ctx); e != nil || scope != p.folderID || !permitted() {
			stop = true
			continue
		}
		data := p.files[i].Bytes
		if e = fence.reserve(read, writer, p.folderID, row.Name, data, clock()); e != nil {
			row.Result = "fenced"
			stop = true
			continue
		}
		if !permitted() {
			row.Result = "fenced"
			stop = true
			continue
		}
		item, e := c.dropboxSendCreate(ctx, writer.token, p.folderID, row.Name, data)
		if errors.Is(e, ErrDropboxCreateConflict) {
			row.Result = dropboxFillConflict
			continue
		}
		if e != nil {
			row.Result = "unknown"
			stop = true
			continue
		}
		downloaded, e := c.Download(ctx, item.ID)
		if e != nil || downloaded.Entry != item || !bytes.Equal(downloaded.Data, data) || !permitted() {
			row.Result = "unknown"
			stop = true
			continue
		}
		row.Result = "verified"
	}
	return out, nil
}
