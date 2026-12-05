package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const googleDriveOrigin = "https://www.googleapis.com"
const googleFields = "id,name,mimeType,parents,version,size,trashed,sha256Checksum,capabilities(canDownload)"
const googleFolder = "application/vnd.google-apps.folder"
const googleShortcut = "application/vnd.google-apps.shortcut"

type googleEntry struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	MIME         string   `json:"mimeType"`
	Parents      []string `json:"parents"`
	Version      string   `json:"version"`
	Size         string   `json:"size"`
	Trashed      *bool    `json:"trashed"`
	SHA256       string   `json:"sha256Checksum"`
	Capabilities struct {
		CanDownload *bool `json:"canDownload"`
	} `json:"capabilities"`
}

// GooglePickerCatalog accepts a previously approved Picker folder and its
// scoped bearer from a trusted caller. It owns neither OAuth nor UI and never
// assumes drive.file can observe all children of an existing selected folder.
type GooglePickerCatalog struct {
	base, folder, token string
	http                *http.Client
}

var _ BinaryReader = (*GooglePickerCatalog)(nil)

func NewGooglePickerCatalog(folder, token string) (*GooglePickerCatalog, error) {
	return newGooglePickerCatalog(googleDriveOrigin, folder, token, nil)
}
func newGooglePickerCatalog(base, folder, token string, tr http.RoundTripper) (*GooglePickerCatalog, error) {
	origin, e := httpsOrigin(base)
	if e != nil || !providerID.MatchString(folder) || folder == "root" || len(token) > 16384 || !bearer.MatchString(token) {
		return nil, ErrInvalid
	}
	return &GooglePickerCatalog{origin, folder, token, providerHTTP(tr)}, nil
}
func (*GooglePickerCatalog) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true, NativeDocumentExport: true}
}
func (c *GooglePickerCatalog) get(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/drive/v3/files"+path+"?"+q.Encode(), nil)
	if e != nil {
		return nil, ErrProvider
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Encoding", "identity")
	r, e := c.http.Do(req)
	if e != nil {
		return nil, ErrProvider
	}
	return r, nil
}
func (c *GooglePickerCatalog) meta(ctx context.Context, id string) (googleEntry, error) {
	if !providerID.MatchString(id) {
		return googleEntry{}, ErrInvalid
	}
	r, e := c.get(ctx, "/"+id, url.Values{"fields": {googleFields}})
	if e != nil {
		return googleEntry{}, e
	}
	var x googleEntry
	if e = readJSON(r, &x); e != nil {
		return googleEntry{}, e
	}
	if x.ID != id || !validGoogleEntry(x) {
		return googleEntry{}, ErrScope
	}
	return x, nil
}
func validGoogleEntry(x googleEntry) bool {
	n, e := strconv.ParseUint(x.Version, 10, 64)
	return providerID.MatchString(x.ID) && safeName(x.Name) && x.MIME != "" && len(x.MIME) < 256 && x.Trashed != nil && !*x.Trashed && e == nil && n != 0
}
func (c *GooglePickerCatalog) exactParent(x googleEntry) bool {
	return len(x.Parents) == 1 && x.Parents[0] == c.folder && x.ID != c.folder
}
func projectGoogle(x googleEntry) (Entry, error) {
	e := Entry{ID: x.ID, Name: x.Name, Version: x.Version}
	switch {
	case x.MIME == googleFolder:
		e.Kind = KindFolder
	case x.MIME == googleShortcut:
		e.Kind = KindShortcut
	case strings.HasPrefix(x.MIME, "application/vnd.google-apps."):
		e.Kind = KindDocument
		e.DocumentExport = googleDocumentFormats[x.MIME].extension
	default:
		e.Kind = KindBinary
		n, err := strconv.ParseInt(x.Size, 10, 64)
		if err != nil || n < 0 {
			return Entry{}, ErrProvider
		}
		e.Bytes = n
	}
	return e, nil
}
func (c *GooglePickerCatalog) List(ctx context.Context) (Catalog, error) {
	root, e := c.meta(ctx, c.folder)
	if e != nil {
		return Catalog{}, e
	}
	if root.MIME != googleFolder {
		return Catalog{}, ErrScope
	}
	q := url.Values{"q": {"'" + c.folder + "' in parents and trashed = false"}, "spaces": {"drive"}, "pageSize": {strconv.Itoa(maxPageItems)}, "fields": {"nextPageToken,incompleteSearch,files(" + googleFields + ")"}}
	out := make([]Entry, 0)
	seen := map[string]bool{}
	cursors := map[string]bool{}
	for page := 1; ; page++ {
		resp, e := c.get(ctx, "", q)
		if e != nil {
			return Catalog{}, e
		}
		var rows struct {
			Files      []googleEntry `json:"files"`
			Next       string        `json:"nextPageToken"`
			Incomplete bool          `json:"incompleteSearch"`
		}
		if e = readJSON(resp, &rows); e != nil {
			return Catalog{}, e
		}
		if rows.Incomplete || rows.Files == nil || len(rows.Files) > maxPageItems {
			return Catalog{}, ErrIncomplete
		}
		for _, row := range rows.Files {
			if !validGoogleEntry(row) || !c.exactParent(row) || seen[row.ID] {
				return Catalog{}, ErrIncomplete
			}
			item, e := projectGoogle(row)
			if e != nil {
				return Catalog{}, e
			}
			seen[row.ID] = true
			out = append(out, item)
		}
		if rows.Next == "" {
			break
		}
		if page >= maxCatalogPages || !safeCursor(rows.Next) || cursors[rows.Next] {
			return Catalog{}, ErrIncomplete
		}
		cursors[rows.Next] = true
		q.Set("pageToken", rows.Next)
	}
	current, e := c.meta(ctx, c.folder)
	if e != nil {
		return Catalog{}, e
	}
	if current.MIME != googleFolder || current.Name != root.Name || current.Version != root.Version {
		return Catalog{}, ErrIncomplete
	}
	return Catalog{Coverage: AuthorizedSubset, Entries: out}, nil
}
func (c *GooglePickerCatalog) Download(ctx context.Context, id string) (Download, error) {
	return c.downloadApproved(ctx, id, nil)
}

// Import requires an exact reviewed version and Google download entitlement.
func (c *GooglePickerCatalog) downloadApproved(ctx context.Context, id string, wanted *Entry) (Download, error) {
	root, e := c.meta(ctx, c.folder)
	if e != nil {
		return Download{}, e
	}
	if root.MIME != googleFolder {
		return Download{}, ErrScope
	}
	before, e := c.meta(ctx, id)
	if e != nil {
		return Download{}, e
	}
	if !c.exactParent(before) {
		return Download{}, ErrScope
	}
	entry, e := projectGoogle(before)
	if e != nil {
		return Download{}, e
	}
	if wanted != nil && (entry != *wanted || before.Capabilities.CanDownload == nil || !*before.Capabilities.CanDownload) {
		return Download{}, ErrScope
	}
	if entry.Kind != KindBinary || entry.Bytes > maxBinary {
		return Download{}, ErrUnsupported
	}
	resp, e := c.get(ctx, "/"+id, url.Values{"alt": {"media"}})
	if e != nil {
		return Download{}, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != entry.Bytes) || (resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return Download{}, ErrProvider
	}
	data, e := bounded(resp.Body, entry.Bytes)
	if e != nil || int64(len(data)) != entry.Bytes {
		return Download{}, ErrIncomplete
	}
	keep := false
	defer func() {
		if !keep {
			clear(data)
		}
	}()
	digest := sha256.Sum256(data)
	sum := hex.EncodeToString(digest[:])
	if before.SHA256 != "" && before.SHA256 != sum {
		return Download{}, ErrIncomplete
	}
	after, e := c.meta(ctx, id)
	if e != nil {
		return Download{}, e
	}
	if (wanted != nil && (after.Capabilities.CanDownload == nil || !*after.Capabilities.CanDownload)) || !c.exactParent(after) || after.Version != before.Version || after.Name != before.Name || after.MIME != before.MIME || after.Size != before.Size || after.SHA256 != before.SHA256 {
		return Download{}, ErrIncomplete
	}
	keep = true
	return Download{Entry: entry, Data: data, SHA256: sum}, nil
}
