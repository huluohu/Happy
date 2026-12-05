package cloudstorage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Google's native documents do not expose the checksum of a converted Office
// file. Bind the approved ID, name and revision both before and after conversion,
// then hash the actual returned bytes for the local download.
const googleMaxDocument = 10_000_000

type googleDocumentFormat struct {
	extension, mime, mainPart string
}

var googleDocumentFormats = map[string]googleDocumentFormat{
	"application/vnd.google-apps.document":     {"docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "word/document.xml"},
	"application/vnd.google-apps.spreadsheet":  {"xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xl/workbook.xml"},
	"application/vnd.google-apps.presentation": {"pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "ppt/presentation.xml"},
}

func plausibleOfficePackage(data []byte, format googleDocumentFormat) bool {
	// Validate the required directory entries without expanding any compressed
	// content or opening externally linked files or documents.
	if len(data) < 4 || string(data[:4]) != "PK\x03\x04" {
		return false
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) > 16000 {
		return false
	}
	var typeCount, partCount int
	for _, f := range z.File {
		if f.Name == "[Content_Types].xml" && !f.FileInfo().IsDir() {
			typeCount++
		}
		if f.Name == format.mainPart && !f.FileInfo().IsDir() {
			partCount++
		}
	}
	return typeCount == 1 && partCount == 1
}

func (r *GooglePickerCatalog) exportDocument(ctx context.Context, id, name, version, extension string) (Download, error) {
	if !providerID.MatchString(id) || !safeName(name) || strings.ContainsAny(name, "/\\") || !safeName(name+"."+extension) || name == "." || name == ".." {
		return Download{}, ErrInvalid
	}
	root, e := r.meta(ctx, r.folder)
	if e != nil || root.MIME != googleFolder {
		return Download{}, ErrScope
	}
	before, e := r.meta(ctx, id)
	if e != nil || !r.exactParent(before) || before.Name != name || before.Version != version || before.Capabilities.CanDownload == nil || !*before.Capabilities.CanDownload {
		return Download{}, ErrScope
	}
	format, ok := googleDocumentFormats[before.MIME]
	if !ok || format.extension != extension {
		return Download{}, ErrScope
	}
	response, e := r.get(ctx, "/"+id+"/export", url.Values{"mimeType": {format.mime}})
	if e != nil {
		return Download{}, e
	}
	defer response.Body.Close()
	media, _, mimeErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	encoding := response.Header.Get("Content-Encoding")
	if response.StatusCode != http.StatusOK || mimeErr != nil || (media != format.mime && media != "application/octet-stream") || (encoding != "" && encoding != "identity") || response.ContentLength > googleMaxDocument {
		return Download{}, ErrProvider
	}
	data, e := bounded(response.Body, googleMaxDocument)
	if e != nil || (response.ContentLength >= 0 && int64(len(data)) != response.ContentLength) || !plausibleOfficePackage(data, format) {
		clear(data)
		return Download{}, ErrProvider
	}
	after, e := r.meta(ctx, id)
	current, folderErr := r.meta(ctx, r.folder)
	if e != nil || folderErr != nil || !r.exactParent(after) || after.Version != before.Version || after.Name != before.Name || after.MIME != before.MIME || after.Capabilities.CanDownload == nil || !*after.Capabilities.CanDownload || current.MIME != googleFolder || current.Name != root.Name || current.Version != root.Version || ctx.Err() != nil {
		clear(data)
		return Download{}, ErrScope
	}
	sum := sha256.Sum256(data)
	return Download{Entry: Entry{ID: id, Name: name + "." + extension, Kind: KindDocument, Version: version, Bytes: int64(len(data)), DocumentExport: extension}, Data: data, SHA256: hex.EncodeToString(sum[:])}, nil
}

func (c *BrowserConnection) GoogleDocument(ctx context.Context, owner, id, name, version, extension string) (Download, error) {
	if ctx == nil || c.provider != "google" {
		return Download{}, ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return Download{}, ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if c.picker == nil || !l.owned(owner) || !l.googleImportIDs[id] {
		c.mu.Unlock()
		return Download{}, ErrScope
	}
	reader, ok := l.reader.(*GooglePickerCatalog)
	remaining := l.expires.Sub(c.clock())
	c.mu.Unlock()
	if !ok || remaining <= 0 {
		return Download{}, ErrScope
	}
	ctx, done := browserOperation(ctx, l.ctx)
	defer done()
	ctx, cancel := context.WithTimeout(ctx, min(remaining, 45*time.Second))
	defer cancel()
	result, e := reader.exportDocument(ctx, id, name, version, extension)
	if e != nil {
		return Download{}, e
	}
	c.mu.Lock()
	valid := ctx.Err() == nil && c.lease == l && c.clock().Before(l.expires)
	c.mu.Unlock()
	if !valid {
		clear(result.Data)
		return Download{}, ErrScope
	}
	return result, nil
}
