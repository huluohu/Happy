package cloudstorage

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf16"
)

var (
	ErrDropboxCreateConflict = errors.New("dropbox create-only destination already exists")
	ErrDropboxCreateUnknown  = errors.New("dropbox create-only outcome is unknown; do not retry")
)

func dropboxASCIIHeader(v any) (string, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	var out strings.Builder
	for _, c := range string(raw) {
		switch {
		case c < 128:
			out.WriteRune(c)
		case c <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", c)
		default:
			hi, lo := utf16.EncodeRune(c)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
		}
	}
	return out.String(), nil
}

// dropboxSendCreate sends one already-approved immutable file. It is not an
// approval, receipt journal or retry engine. Product callers must bind the
// separate writer to this exact account/app/folder and reserve a durable
// attempt before using it. Readback is a separate operation.
func (c *DropboxCatalog) dropboxSendCreate(ctx context.Context, writer, folderID, name string, data []byte) (Entry, error) {
	if ctx == nil || ctx.Err() != nil || !dropboxID.MatchString(folderID) || !safeName(name) || strings.ContainsAny(name, "/\\") || name == "." || name == ".." ||
		len(data) > maxBinary || !bearer.MatchString(writer) || len(writer) > 16384 || subtle.ConstantTimeCompare([]byte(writer), []byte(c.token)) == 1 {
		return Entry{}, ErrInvalid
	}
	sum := dropboxContentHash(data)
	header, e := dropboxASCIIHeader(map[string]any{"path": folderID + "/" + name, "mode": "add", "autorename": false, "strict_conflict": true, "content_hash": sum})
	if e != nil || len(header) > 8192 {
		return Entry{}, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.content+"/2/files/upload", bytes.NewReader(data))
	if e != nil {
		return Entry{}, ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Dropbox-API-Arg", header)
	req.Header.Set("Authorization", "Bearer "+writer)
	req.Header.Set("Accept-Encoding", "identity")
	r, e := c.http.Do(req)
	if e != nil {
		return Entry{}, ErrDropboxCreateUnknown
	}
	if r.StatusCode == http.StatusConflict {
		var result struct {
			Error struct {
				Tag    string `json:".tag"`
				Reason struct {
					Tag      string `json:".tag"`
					Conflict struct {
						Tag string `json:".tag"`
					} `json:"conflict"`
				} `json:"reason"`
			} `json:"error"`
		}
		target := &http.Response{StatusCode: 200, Body: r.Body}
		if readJSON(target, &result) == nil && result.Error.Tag == "path" && result.Error.Reason.Tag == "conflict" {
			k := result.Error.Reason.Conflict.Tag
			if k == "file" || k == "folder" || k == "file_ancestor" {
				return Entry{}, ErrDropboxCreateConflict
			}
		}
		return Entry{}, ErrDropboxCreateUnknown
	}
	var v dropboxMeta
	if readJSON(r, &v) != nil {
		return Entry{}, ErrDropboxCreateUnknown
	}
	if v.Tag == "" {
		v.Tag = "file"
	}
	item, e := c.row(v)
	if e != nil || item.Kind != KindBinary || item.Name != name || item.Bytes != int64(len(data)) || v.Hash != sum {
		return Entry{}, ErrDropboxCreateUnknown
	}
	return item, nil
}
