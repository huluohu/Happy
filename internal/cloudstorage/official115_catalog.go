package cloudstorage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrOfficial115Grant is specific to an explicit authentication rejection by
// the official bearer-authenticated API, never by a signed byte origin.
var ErrOfficial115Grant = errors.New("official 115 read authorization rejected")

func readOfficial115Metadata(resp *http.Response, out any) error {
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return ErrOfficial115Grant
	}
	return readJSON(resp, out)
}

const official115ListURL = "https://proapi.115.com/open/ufile/files"

var official115ID = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)

// official115Catalog models the provider's published list response, not the
// Happy-owned 115 reference API. No OAuth or product route enables this yet.
// The approved folder is a local Happy constraint, not an OAuth token scope.
type official115Catalog struct {
	contentOrigin string
	content       *http.Client
	http          *http.Client
	token, folder string
}

func newOfficial115Catalog(token, folder string, tr http.RoundTripper) (*official115Catalog, error) {
	if len(token) > 4096 || !bearer.MatchString(token) || !official115ID.MatchString(folder) {
		return nil, ErrInvalid
	}
	return &official115Catalog{http: providerHTTP(tr), token: token, folder: folder}, nil
}

func (c *official115Catalog) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: c.content != nil}
}

type official115ListRow struct {
	ID          string `json:"fid"`
	Parent      string `json:"pid"`
	Kind        string `json:"fc"`
	Name        string `json:"fn"`
	Active      string `json:"aid"`
	UploadState string `json:"fta"`
	Bytes       *int64 `json:"fs"`
	Updated     *int64 `json:"upt"`
	Pick        string `json:"pc"`
	SHA1        string `json:"sha1"`
}

type official115Page struct {
	OK     *bool                 `json:"state"`
	Code   *int                  `json:"code"`
	Data   *[]official115ListRow `json:"data"`
	Folder json.RawMessage       `json:"cid"`
	Offset *int                  `json:"offset"`
	Limit  *int                  `json:"limit"`
	Count  *int                  `json:"count"`
	Direct *int                  `json:"cur"`
}

type official115TrackedEntry struct {
	Entry
	pick, sha1 string
	updated    int64
}

func (c *official115Catalog) List(ctx context.Context) (Catalog, error) {
	if !official115ReadAllowed(ctx) {
		return Catalog{}, ErrScope
	}
	first, err := c.scan(ctx)
	if err != nil {
		return Catalog{}, err
	}
	second, err := c.scan(ctx)
	if err != nil {
		return Catalog{}, err
	}
	if !official115ReadAllowed(ctx) || !slices.Equal(first, second) {
		return Catalog{}, ErrIncomplete
	}
	out := make([]Entry, 0, len(second))
	for _, row := range second {
		out = append(out, row.Entry)
	}
	return Catalog{Coverage: AuthorizedSubset, Entries: out}, nil
}

func (c *official115Catalog) scan(ctx context.Context) ([]official115TrackedEntry, error) {
	rows := []official115TrackedEntry{}
	seen := make(map[string]struct{})
	total := -1
	for page := 0; page < maxCatalogPages; page++ {
		if !official115ReadAllowed(ctx) {
			return nil, ErrScope
		}
		q := url.Values{"cid": {c.folder}, "cur": {"1"}, "show_dir": {"1"}, "stdir": {"1"}, "limit": {strconv.Itoa(maxPageItems)}, "offset": {strconv.Itoa(len(rows))}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, official115ListURL+"?"+q.Encode(), nil)
		if err != nil {
			return nil, ErrInvalid
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, ErrProvider
		}
		var p official115Page
		if err := readOfficial115Metadata(resp, &p); err != nil {
			return nil, err
		}
		if p.OK == nil || !*p.OK || p.Code == nil || *p.Code != 0 {
			return nil, ErrProvider
		}
		if p.Data == nil || p.Count == nil || p.Offset == nil || p.Limit == nil || p.Direct == nil || *p.Direct != 1 ||
			string(p.Folder) != c.folder || *p.Offset != len(rows) || *p.Limit < 1 || *p.Limit > maxPageItems ||
			*p.Count < 0 || *p.Count > maxCatalogPages*maxPageItems || (total >= 0 && total != *p.Count) {
			return nil, ErrIncomplete
		}
		total = *p.Count
		data := *p.Data
		if len(data) > *p.Limit || len(rows)+len(data) > total || (len(rows)+len(data) < total && len(data) != *p.Limit) {
			return nil, ErrIncomplete
		}
		for _, row := range data {
			if !official115ID.MatchString(row.ID) || row.ID == "0" || row.ID == c.folder || row.Parent != c.folder ||
				row.Active != "1" || !safeName(row.Name) || row.Name == "." || row.Name == ".." || strings.ContainsAny(row.Name, "/\\") {
				return nil, ErrScope
			}
			if _, ok := seen[row.ID]; ok {
				return nil, ErrIncomplete
			}
			seen[row.ID] = struct{}{}
			value := official115TrackedEntry{Entry: Entry{ID: row.ID, Name: row.Name}}
			if row.Updated != nil {
				value.updated = *row.Updated
			}
			switch row.Kind {
			case "0":
				value.Kind = KindFolder
			case "1":
				if row.UploadState != "1" || row.Bytes == nil || *row.Bytes < 0 {
					return nil, ErrIncomplete
				}
				value.Kind, value.Bytes = KindBinary, *row.Bytes
				value.pick, value.sha1 = row.Pick, row.SHA1
				if official115ValidSHA1(row.SHA1) {
					value.Version = strings.ToLower(row.SHA1) + ":" + strconv.FormatInt(value.updated, 10)
				}
			default:
				return nil, ErrIncomplete
			}
			rows = append(rows, value)
		}
		if len(rows) == total {
			slices.SortFunc(rows, func(a, b official115TrackedEntry) int { return cmp.Compare(a.ID, b.ID) })
			return rows, nil
		}
	}
	return nil, ErrIncomplete
}
