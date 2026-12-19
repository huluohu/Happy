package cloudstorage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const baiduAPIOrigin = "https://pan.baidu.com"
const baiduDownloadOrigin = "https://d.pcs.baidu.com"

type BaiduApprovedCatalog struct {
	base, folder, token, downloadOrigin string
	http                                *http.Client
}

var _ BinaryReader = (*BaiduApprovedCatalog)(nil)

// NewBaiduApprovedCatalog accepts a previously authorized explicit folder
// and scoped access token. There is no implicit whole-drive or share access.
// Bearer handling follows the official XPan list query contract only.
func NewBaiduApprovedCatalog(folder, token string) (*BaiduApprovedCatalog, error) {
	return newBaiduApprovedCatalog(baiduAPIOrigin, folder, token, nil)
}
func newBaiduApprovedCatalog(base, folder, token string, tr http.RoundTripper) (*BaiduApprovedCatalog, error) {
	origin, e := httpsOrigin(base)
	if e != nil || folder == "/" || !strings.HasPrefix(folder, "/") || path.Clean(folder) != folder || strings.Contains(folder, "\\") || !safeName(folder) || len(token) > 16384 || !bearer.MatchString(token) {
		return nil, ErrInvalid
	}
	return &BaiduApprovedCatalog{base: origin, folder: folder, token: token, downloadOrigin: baiduDownloadOrigin, http: providerHTTP(tr)}, nil
}
func (*BaiduApprovedCatalog) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true}
}

func (*BaiduApprovedCatalog) String() string     { return "[Baidu catalog settings redacted]" }
func (c *BaiduApprovedCatalog) GoString() string { return c.String() }

// baiduGrantRejected recognizes documented XPan authorization failures.
// Rate limits, missing files and unparseable replies do not retire a grant.
func baiduGrantRejected(errno *int) bool {
	if errno == nil {
		return false
	}
	switch *errno {
	case -6, 20016, 20017, 31045:
		return true
	default:
		return false
	}
}

func (c *BaiduApprovedCatalog) List(ctx context.Context) (Catalog, error) {
	if ctx == nil || ctx.Err() != nil {
		return Catalog{}, ErrInvalid
	}
	out := make([]Entry, 0)
	seen := map[string]bool{}
	paths := map[string]bool{}
	start := 0
	for page := 1; page <= maxCatalogPages; page++ {
		q := url.Values{"method": {"list"}, "dir": {c.folder}, "access_token": {c.token}, "start": {strconv.Itoa(start)}, "limit": {strconv.Itoa(maxPageItems)}}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/rest/2.0/xpan/file?"+q.Encode(), nil)
		if e != nil {
			return Catalog{}, ErrProvider
		}
		if !baiduScheduledAllowed(ctx) {
			return Catalog{}, ErrScope
		}
		resp, e := c.http.Do(req)
		if e != nil {
			return Catalog{}, ErrProvider
		} // Never return URL errors containing the query access token.
		var rows struct {
			Status *int `json:"errno"`
			List   []struct {
				ID     json.Number `json:"fs_id"`
				Path   string      `json:"path"`
				Name   string      `json:"server_filename"`
				Folder *int        `json:"isdir"`
				Bytes  *int64      `json:"size"`
				MD5    string      `json:"md5"`
			} `json:"list"`
		}
		if e = readJSON(resp, &rows); e != nil {
			return Catalog{}, e
		}
		if baiduGrantRejected(rows.Status) {
			return Catalog{}, ErrBaiduGrant
		}
		if rows.Status == nil || *rows.Status != 0 || rows.List == nil || len(rows.List) > maxPageItems {
			return Catalog{}, ErrProvider
		}
		for _, x := range rows.List {
			id, e := strconv.ParseUint(x.ID.String(), 10, 64)
			if e != nil || id == 0 || !safeName(x.Name) || strings.ContainsAny(x.Name, "/\\") || x.Name == "." || x.Name == ".." || x.Path != c.folder+"/"+x.Name ||
				x.Folder == nil || (*x.Folder != 0 && *x.Folder != 1) || seen[x.ID.String()] || paths[x.Path] {
				return Catalog{}, ErrIncomplete
			}
			seen[x.ID.String()], paths[x.Path] = true, true
			e2 := Entry{ID: x.ID.String(), Name: x.Name, Kind: KindFolder}
			if *x.Folder == 0 {
				if x.Bytes == nil || *x.Bytes < 0 {
					return Catalog{}, ErrProvider
				}
				e2.Kind, e2.Bytes = KindBinary, *x.Bytes
				if x.MD5 != "" {
					e2.Version = baiduCatalogVersion(x.MD5)
					if e2.Version == "" {
						return Catalog{}, ErrIncomplete
					}
				}
			}
			out = append(out, e2)
		}
		if len(rows.List) < maxPageItems {
			return Catalog{Coverage: AuthorizedSubset, Entries: out}, nil
		}
		start += len(rows.List)
	}
	return Catalog{}, ErrIncomplete
}
