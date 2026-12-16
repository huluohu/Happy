package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const baiduCatalogVersionPrefix = "baidu-md5-v1."

// The provider digest is a version-consistency hint. It does not replace
// exact folder membership, byte verification or local SHA-256.
func baiduCatalogVersion(digest string) string {
	if len(digest) != md5.Size*2 {
		return ""
	}
	b, err := hex.DecodeString(digest)
	if err != nil || len(b) != md5.Size {
		return ""
	}
	return baiduCatalogVersionPrefix + strings.ToLower(digest)
}

func validBaiduCatalogVersion(version string) bool {
	return version == "" || strings.HasPrefix(version, baiduCatalogVersionPrefix) &&
		baiduCatalogVersion(strings.TrimPrefix(version, baiduCatalogVersionPrefix)) == version
}

type baiduFileSnapshot struct {
	path, name, md5, link string
	size                  int64
}

func (c *BaiduApprovedCatalog) fileMetadata(ctx context.Context, id string, needLink bool) (baiduFileSnapshot, error) {
	rawID, err := strconv.ParseInt(id, 10, 64)
	if ctx == nil || ctx.Err() != nil || err != nil || rawID < 1 || strconv.FormatInt(rawID, 10) != id {
		return baiduFileSnapshot{}, ErrInvalid
	}
	q := url.Values{
		"method": {"filemetas"}, "fsids": {"[" + id + "]"},
		"access_token": {c.token},
	}
	// Baidu's filemetas contract makes dlink optional. Request it only
	// for the initial download, not the authenticated metadata proof.
	if needLink {
		q.Set("dlink", "1")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/rest/2.0/xpan/multimedia?"+q.Encode(), nil)
	if err != nil {
		return baiduFileSnapshot{}, ErrProvider
	}
	if !baiduScheduledAllowed(ctx) {
		return baiduFileSnapshot{}, ErrScope
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return baiduFileSnapshot{}, ErrProvider
	}
	var outer struct {
		Errno *int `json:"errno"`
		List  []struct {
			ID     json.Number `json:"fs_id"`
			Folder *int        `json:"isdir"`
			Size   *int64      `json:"size"`
			Path   string      `json:"path"`
			Name   string      `json:"filename"`
			MD5    string      `json:"md5"`
			Link   string      `json:"dlink"`
		} `json:"list"`
	}
	if err := readJSON(resp, &outer); err != nil {
		return baiduFileSnapshot{}, err
	}
	if outer.Errno != nil && *outer.Errno == -6 {
		return baiduFileSnapshot{}, ErrBaiduGrant
	}
	if outer.Errno == nil || *outer.Errno != 0 || len(outer.List) != 1 {
		return baiduFileSnapshot{}, ErrProvider
	}
	v := outer.List[0]
	if v.ID.String() != id || v.Folder == nil || *v.Folder != 0 || !safeName(v.Name) ||
		strings.ContainsAny(v.Name, "/\\") || v.Name == "." || v.Name == ".." || v.Path != c.folder+"/"+v.Name {
		return baiduFileSnapshot{}, ErrScope
	}
	m, err := hex.DecodeString(v.MD5)
	if err != nil || len(m) != md5.Size || v.Size == nil || *v.Size < 0 || needLink && (len(v.Link) == 0 || len(v.Link) > 8192) {
		return baiduFileSnapshot{}, ErrProvider
	}
	return baiduFileSnapshot{path: v.Path, name: v.Name, md5: strings.ToLower(v.MD5), link: v.Link, size: *v.Size}, nil
}

// baiduDownloadURL admits only the documented initial CDN origin. The
// product neither sends a request to a redirect nor gives clients the dlink.
func baiduDownloadURL(link, admittedOrigin, token string) (*url.URL, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Scheme+"://"+u.Host != admittedOrigin ||
		u.User != nil || u.Opaque != "" || u.Fragment != "" || !safeName(u.Path) ||
		!strings.HasPrefix(u.Path, "/file/") || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, "\\") {
		return nil, ErrScope
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, ErrProvider
	}
	for k := range q {
		if strings.EqualFold(k, "access_token") {
			return nil, ErrProvider
		}
	}
	// Do not re-encode the provider's existing signed query.
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += "access_token=" + url.QueryEscape(token)
	return u, nil
}

// downloadCatalogSelection applies the optional Baidu list proof before the
// CDN request. Other catalog readers retain their original contract.
func downloadCatalogSelection(ctx context.Context, r BinaryReader, reviewed Entry) (Download, error) {
	if c, ok := r.(*BaiduApprovedCatalog); ok {
		return c.download(ctx, reviewed.ID, &reviewed)
	}
	return r.Download(ctx, reviewed.ID)
}

func (c *BaiduApprovedCatalog) Download(ctx context.Context, id string) (Download, error) {
	return c.download(ctx, id, nil)
}

func (c *BaiduApprovedCatalog) download(ctx context.Context, id string, reviewed *Entry) (Download, error) {
	before, err := c.fileMetadata(ctx, id, true)
	if err != nil {
		return Download{}, err
	}
	entry := Entry{ID: id, Name: before.name, Kind: KindBinary, Bytes: before.size}
	if reviewed != nil {
		if reviewed.Version != "" {
			entry.Version = baiduCatalogVersion(before.md5)
		}
		if entry != *reviewed {
			return Download{}, ErrScope
		}
	}
	if before.size > maxBinary {
		return Download{}, ErrUnsupported
	}
	u, err := baiduDownloadURL(before.link, c.downloadOrigin, c.token)
	if err != nil {
		return Download{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Download{}, ErrProvider
	}
	req.Header.Set("User-Agent", "pan.baidu.com")
	req.Header.Set("Accept-Encoding", "identity")
	if !baiduScheduledAllowed(ctx) {
		return Download{}, ErrScope
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Download{}, ErrProvider
	}
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != before.size) ||
		(resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		resp.Body.Close()
		return Download{}, ErrProvider
	}
	data, err := bounded(resp.Body, before.size)
	resp.Body.Close()
	if err != nil || int64(len(data)) != before.size {
		return Download{}, ErrIncomplete
	}
	md := md5.Sum(data) // Provider consistency check, not a trust primitive.
	if hex.EncodeToString(md[:]) != before.md5 {
		return Download{}, ErrIncomplete
	}
	after, err := c.fileMetadata(ctx, id, false)
	if err != nil {
		clear(data)
		return Download{}, err
	}
	if after.path != before.path || after.name != before.name || after.md5 != before.md5 || after.size != before.size {
		clear(data)
		return Download{}, ErrIncomplete
	}
	digest := sha256.Sum256(data)
	return Download{
		Entry: entry,
		Data:  data, SHA256: hex.EncodeToString(digest[:]),
	}, nil
}
