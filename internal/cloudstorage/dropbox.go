package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
)

const dropboxAPI = "https://api.dropboxapi.com"
const dropboxContent = "https://content.dropboxapi.com"

var dropboxID = regexp.MustCompile(`^id:[A-Za-z0-9_-]{1,240}$`)
var dropboxRevision = regexp.MustCompile(`^[0-9a-f]{1,128}$`)
var dropboxHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type DropboxCatalog struct {
	api, content, folder, token string
	http                        *http.Client
}

var _ BinaryReader = (*DropboxCatalog)(nil)

func (*DropboxCatalog) String() string     { return "[Dropbox catalog settings redacted]" }
func (c *DropboxCatalog) GoString() string { return c.String() }
func (*DropboxCatalog) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true}
}

func dropboxPath(v string) bool {
	return v != "/" && strings.HasPrefix(v, "/") && path.Clean(v) == v && safeName(v) && !strings.Contains(v, "\\")
}
func newDropboxCatalog(api, content, folder, token string, tr http.RoundTripper) (*DropboxCatalog, error) {
	a, e := httpsOrigin(api)
	if e != nil {
		return nil, e
	}
	d, e := httpsOrigin(content)
	if e != nil || !dropboxPath(folder) || !bearer.MatchString(token) || len(token) > 16384 {
		return nil, ErrInvalid
	}
	return &DropboxCatalog{a, d, folder, token, providerHTTP(tr)}, nil
}

type dropboxMeta struct {
	Tag         string `json:".tag"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path_lower"`
	Rev         string `json:"rev"`
	Hash        string `json:"content_hash"`
	Size        *int64 `json:"size"`
	CanDownload *bool  `json:"is_downloadable"`
}

func (c *DropboxCatalog) row(v dropboxMeta) (Entry, error) {
	if !dropboxID.MatchString(v.ID) || !dropboxPath(v.Path) || path.Dir(v.Path) != c.folder || !safeName(v.Name) || strings.ContainsAny(v.Name, "/\\") || v.Name == "." || v.Name == ".." {
		return Entry{}, ErrScope
	}
	if v.Tag == "folder" {
		return Entry{ID: v.ID, Name: v.Name, Kind: KindFolder}, nil
	}
	if v.Tag == "file" && v.CanDownload != nil && !*v.CanDownload && dropboxRevision.MatchString(v.Rev) {
		return Entry{ID: v.ID, Name: v.Name, Kind: KindDocument, Version: v.Rev}, nil
	}
	if v.Tag == "file" && v.Size != nil && *v.Size >= 0 && dropboxRevision.MatchString(v.Rev) && dropboxHashPattern.MatchString(v.Hash) {
		return Entry{ID: v.ID, Name: v.Name, Kind: KindBinary, Version: v.Rev, Bytes: *v.Size}, nil
	}
	return Entry{}, ErrIncomplete
}
func (c *DropboxCatalog) post(ctx context.Context, dest, path string, payload map[string]any, content bool) (*http.Response, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	b, e := json.Marshal(payload)
	if e != nil {
		return nil, ErrInvalid
	}
	var body io.Reader
	if !content {
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, dest+path, body)
	if e != nil {
		return nil, ErrProvider
	}
	if content {
		req.Header.Set("Dropbox-API-Arg", string(b))
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Encoding", "identity")
	r, e := c.http.Do(req)
	if e != nil {
		return nil, ErrProvider
	}
	return r, nil
}
func (c *DropboxCatalog) List(ctx context.Context) (Catalog, error) {
	output := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{}}
	ids, paths, cursors := map[string]bool{}, map[string]bool{}, map[string]bool{}
	endpoint, payload := "/2/files/list_folder", map[string]any{"path": c.folder, "recursive": false, "include_deleted": false, "limit": maxPageItems}
	for n := 0; n < maxCatalogPages; n++ {
		r, e := c.post(ctx, c.api, endpoint, payload, false)
		if e != nil {
			return Catalog{}, e
		}
		var page struct {
			Entries []dropboxMeta `json:"entries"`
			Cursor  string        `json:"cursor"`
			More    *bool         `json:"has_more"`
		}
		if e = readJSON(r, &page); e != nil || page.Entries == nil || page.More == nil || len(page.Entries) > maxPageItems || !safeCursor(page.Cursor) {
			return Catalog{}, ErrIncomplete
		}
		for _, v := range page.Entries {
			item, e := c.row(v)
			if e != nil || ids[v.ID] || paths[v.Path] {
				return Catalog{}, ErrIncomplete
			}
			ids[v.ID], paths[v.Path] = true, true
			output.Entries = append(output.Entries, item)
		}
		if !*page.More {
			return output, nil
		}
		if cursors[page.Cursor] {
			return Catalog{}, ErrIncomplete
		}
		cursors[page.Cursor] = true
		endpoint, payload = "/2/files/list_folder/continue", map[string]any{"cursor": page.Cursor}
	}
	return Catalog{}, ErrIncomplete
}
func (c *DropboxCatalog) metadata(ctx context.Context, id string) (dropboxMeta, Entry, error) {
	if !dropboxID.MatchString(id) {
		return dropboxMeta{}, Entry{}, ErrInvalid
	}
	r, e := c.post(ctx, c.api, "/2/files/get_metadata", map[string]any{"path": id, "include_deleted": false}, false)
	if e != nil {
		return dropboxMeta{}, Entry{}, e
	}
	var m dropboxMeta
	if e = readJSON(r, &m); e != nil || m.ID != id {
		return dropboxMeta{}, Entry{}, ErrProvider
	}
	item, e := c.row(m)
	return m, item, e
}
func sameDropboxSnapshot(a, b dropboxMeta) bool {
	return (b.CanDownload == nil || *b.CanDownload) && a.Tag == b.Tag && a.ID == b.ID && a.Name == b.Name && a.Path == b.Path && a.Hash == b.Hash && a.Rev == b.Rev && a.Size != nil && b.Size != nil && *a.Size == *b.Size
}
func (c *DropboxCatalog) Download(ctx context.Context, id string) (Download, error) {
	return c.downloadExpected(ctx, id, nil)
}

func (c *DropboxCatalog) downloadExpected(ctx context.Context, id string, expected *Entry) (Download, error) {
	old, item, e := c.metadata(ctx, id)
	if e != nil {
		return Download{}, e
	}
	if item.Kind != KindBinary || item.Bytes > maxBinary || expected != nil && item != *expected {
		return Download{}, ErrUnsupported
	}
	r, e := c.post(ctx, c.content, "/2/files/download", map[string]any{"path": id}, true)
	if e != nil {
		return Download{}, e
	}
	defer r.Body.Close()
	v := r.Header.Values("Dropbox-API-Result")
	if r.StatusCode != 200 || len(v) != 1 || len(v[0]) > 16000 || (r.ContentLength >= 0 && r.ContentLength != item.Bytes) ||
		(r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity") {
		return Download{}, ErrProvider
	}
	var receipt dropboxMeta
	if e = readJSON(&http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(v[0]))}, &receipt); e != nil {
		return Download{}, ErrIncomplete
	}
	// The download header is concrete FileMetadata, not the get_metadata union.
	if receipt.Tag == "" {
		receipt.Tag = "file"
	}
	if !sameDropboxSnapshot(old, receipt) {
		return Download{}, ErrIncomplete
	}
	b, e := bounded(r.Body, item.Bytes)
	r.Body.Close()
	if e != nil || int64(len(b)) != item.Bytes || dropboxContentHash(b) != old.Hash {
		return Download{}, ErrIncomplete
	}
	current, _, e := c.metadata(ctx, id)
	if e != nil || !sameDropboxSnapshot(old, current) {
		return Download{}, ErrIncomplete
	}
	dig := sha256.Sum256(b)
	return Download{Entry: item, Data: b, SHA256: hex.EncodeToString(dig[:])}, nil
}
