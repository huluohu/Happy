// Package onedrive provides the folder-scoped, read-only Microsoft Graph
// client. Management authorization and the token lifecycle are caller-owned.
package onedrive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	ErrOutsideFolder = errors.New("onedrive item is not an ordinary item in the selected folder")
	ErrProvider      = errors.New("onedrive provider response rejected")
	ErrChanged       = errors.New("onedrive item changed during read")
	ErrLimit         = errors.New("onedrive read exceeds the current limit")
	idPattern        = regexp.MustCompile(`^[A-Za-z0-9!_-]{1,160}$`)
	tokenPattern     = regexp.MustCompile(`^[!-~]+$`)
)

const maxMetadataBytes = 4 << 20
const maxDownloadBytes = 16 << 20
const maxDepth = 40
const maxListPages = 20
const maxListItems = 5000
const maxPageItems = 500
const fields = "id,name,parentReference,folder,file,remoteItem,eTag,cTag,size"

type Config struct {
	GraphBase, DownloadOrigin, DriveID, FolderID, Token string
	GraphTransport, DownloadTransport                   http.RoundTripper
}

type Client struct {
	graphBase, downloadOrigin, drive, folder, ceiling, token string
	graph, download                                          *http.Client
}

type Entry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Folder   bool   `json:"folder"`
	Size     int64  `json:"size"`
	Revision string `json:"revision,omitempty"`
}

type Download struct {
	Name  string
	Bytes []byte
}

func exportRevision(tag string) string {
	if tag == "" {
		return ""
	}
	d := sha256.Sum256([]byte(tag))
	return hex.EncodeToString(d[:])
}

type item struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	ETag   string `json:"eTag"`
	CTag   string `json:"cTag"`
	Size   *int64 `json:"size"`
	Parent struct {
		ID    string `json:"id"`
		Drive string `json:"driveId"`
	} `json:"parentReference"`
	Folder *struct{} `json:"folder"`
	File   *struct{} `json:"file"`
	Remote *struct{} `json:"remoteItem"`
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, ErrProvider
	}
	return u, nil
}

func New(cfg Config) (*Client, error) {
	graph, err := httpsURL(cfg.GraphBase)
	if err != nil || graph.EscapedPath() != "/v1.0" || graph.RawQuery != "" || graph.ForceQuery {
		return nil, ErrProvider
	}
	download, err := httpsURL(cfg.DownloadOrigin)
	if err != nil || download.EscapedPath() != "" || download.RawQuery != "" || download.ForceQuery || strings.EqualFold(graph.Host, download.Host) {
		return nil, ErrProvider
	}
	if !idPattern.MatchString(cfg.DriveID) || !idPattern.MatchString(cfg.FolderID) || len(cfg.Token) > 16384 || !tokenPattern.MatchString(cfg.Token) {
		return nil, ErrProvider
	}
	newHTTP := func(t http.RoundTripper) *http.Client {
		if t == nil {
			// No process-level proxy or cookie jar. Only unmodified trusted TLS.
			t = &http.Transport{ForceAttemptHTTP2: true}
		}
		return &http.Client{Transport: t, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Client{graphBase: graph.String(), downloadOrigin: download.Host, drive: cfg.DriveID, folder: cfg.FolderID, ceiling: cfg.FolderID, token: cfg.Token, graph: newHTTP(cfg.GraphTransport), download: newHTTP(cfg.DownloadTransport)}, nil
}

func (c *Client) get(ctx context.Context, id, suffix string) (*http.Response, error) {
	if !idPattern.MatchString(id) {
		return nil, ErrOutsideFolder
	}
	endpoint := c.graphBase + "/drives/" + c.drive + "/items/" + id + suffix
	if suffix != "/content" {
		endpoint += "?$select=" + fields
	}
	return c.graphGET(ctx, endpoint)
}

func (c *Client) graphGET(ctx context.Context, endpoint string) (*http.Response, error) {
	if !scheduledRequestAllowed(ctx) {
		return nil, ErrDisconnected
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, ErrProvider
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	out, err := c.graph.Do(req)
	if err != nil {
		return nil, ErrProvider
	} // Neither token nor provider URL enters errors.
	switch out.StatusCode {
	case http.StatusTooManyRequests:
		delay := 60 * time.Second
		retry := strings.TrimSpace(out.Header.Get("Retry-After"))
		if seconds, e := strconv.ParseUint(retry, 10, 64); e == nil {
			// Any value beyond a day outlives every supported job.
			delay = max(time.Second, time.Duration(min(seconds, 86400))*time.Second)
		} else if errors.Is(e, strconv.ErrRange) {
			delay = 24 * time.Hour
		} else if until, e := http.ParseTime(retry); e == nil {
			delay = max(time.Second, time.Until(until))
		}
		_ = out.Body.Close()
		return nil, &Throttled{Delay: delay}
	case http.StatusUnauthorized, http.StatusForbidden:
		_ = out.Body.Close()
		return nil, errors.Join(ErrProvider, ErrProviderGrant)
	}
	return out, nil
}

func boundedRead(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, ErrProvider
	}
	if int64(len(data)) > max {
		return nil, ErrLimit
	}
	return data, nil
}

func readJSON(r *http.Response, dst any) error {
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return ErrProvider
	}
	data, err := boundedRead(r.Body, maxMetadataBytes)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, dst) != nil {
		return ErrProvider
	}
	return nil
}

func (c *Client) ordinary(i item) bool {
	return i.Remote == nil && i.Parent.Drive == c.drive && idPattern.MatchString(i.ID) && i.Name != "" && len(i.Name) <= 1024 && (i.Folder == nil) != (i.File == nil)
}

func (c *Client) beneath(ctx context.Context, id string) (item, error) {
	var first item
	visited := make(map[string]bool)
	seenScope := false
	for range maxDepth {
		if !idPattern.MatchString(id) || visited[id] {
			return item{}, ErrOutsideFolder
		}
		visited[id] = true
		resp, err := c.get(ctx, id, "")
		if err != nil {
			return item{}, err
		}
		var current item
		if err = readJSON(resp, &current); err != nil {
			return item{}, err
		}
		if current.ID != id || !c.ordinary(current) || (first.ID != "" && current.Folder == nil) {
			return item{}, ErrOutsideFolder
		}
		if first.ID == "" {
			first = current
		}
		if id == c.folder {
			if current.Folder == nil {
				return item{}, ErrOutsideFolder
			}
			seenScope = true
		}
		if id == c.ceiling {
			if !seenScope || current.Folder == nil {
				return item{}, ErrOutsideFolder
			}
			return first, nil
		}
		id = current.Parent.ID
	}
	return item{}, ErrOutsideFolder
}

// pageEndpoint validates the entire provider-issued URL and preserves its
// raw query. The next page can only repeat the same authorized children API.
func (c *Client) pageEndpoint(folder, raw string) (endpoint, cursor string, err error) {
	if len(raw) > 8192 {
		return "", "", ErrLimit
	}
	target, e := httpsURL(raw)
	expected, _ := url.Parse(c.graphBase + "/drives/" + c.drive + "/items/" + folder + "/children")
	if e != nil || !strings.EqualFold(target.Host, expected.Host) || target.Path != expected.Path || target.RawFragment != "" || target.RawQuery == "" {
		return "", "", ErrProvider
	}
	q, e := url.ParseQuery(target.RawQuery)
	if e != nil {
		return "", "", ErrProvider
	}
	for k, v := range q {
		if len(v) != 1 {
			return "", "", ErrProvider
		}
		switch k {
		case "$skiptoken":
			if len(v[0]) > 8192 || !tokenPattern.MatchString(v[0]) {
				return "", "", ErrProvider
			}
		case "$select":
			if v[0] != fields {
				return "", "", ErrProvider
			}
		case "$top":
			n, e := strconv.Atoi(v[0])
			if e != nil || n < 1 || n > maxPageItems {
				return "", "", ErrProvider
			}
		default:
			return "", "", ErrProvider
		}
	}
	cursor = q.Get("$skiptoken")
	if cursor == "" {
		return "", "", ErrProvider
	}
	expected.RawQuery = target.RawQuery
	return expected.String(), cursor, nil
}

// List returns all bounded pages of immediate ordinary children, or no data
// if a page cannot be safely obtained and verified.
func (c *Client) List(ctx context.Context, folder string) ([]Entry, error) {
	return c.listDirect(ctx, folder, nil)
}

func (c *Client) listDirect(ctx context.Context, folder string, blocked map[string]bool) ([]Entry, error) {
	before, err := c.beneath(ctx, folder)
	if err != nil {
		return nil, err
	}
	if before.Folder == nil {
		return nil, ErrOutsideFolder
	}
	resp, err := c.get(ctx, folder, "/children")
	if err != nil {
		return nil, err
	}
	results := make([]Entry, 0)
	seen := make(map[string]bool)
	cursors := make(map[string]bool)
	total := 0
	for page := 1; ; page++ {
		var list struct {
			Value []item `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		if err = readJSON(resp, &list); err != nil {
			return nil, err
		}
		if list.Value == nil {
			return nil, ErrProvider
		}
		total += len(list.Value)
		if len(list.Value) > maxPageItems || total > maxListItems {
			return nil, ErrLimit
		}
		for _, i := range list.Value {
			if !c.ordinary(i) || i.Parent.ID != folder {
				if scheduledRequestStrict(ctx) && i.Remote == nil {
					return nil, ErrChanged
				}
				if blocked != nil {
					if i.Name == "" || len(i.Name) > 1024 {
						return nil, ErrProvider
					}
					blocked[fillName(i.Name)] = true
				}
				continue
			}
			if seen[i.ID] {
				return nil, ErrChanged
			}
			seen[i.ID] = true
			e := Entry{ID: i.ID, Name: i.Name, Folder: i.Folder != nil}
			if i.Size != nil && *i.Size >= 0 {
				e.Size = *i.Size
				if i.File != nil && *i.Size <= maxDownloadBytes {
					e.Revision = exportRevision(i.ETag)
				}
			}
			results = append(results, e)
		}
		if list.Next == "" {
			break
		}
		if page >= maxListPages {
			return nil, ErrLimit
		}
		address, cursor, e := c.pageEndpoint(folder, list.Next)
		if e != nil {
			return nil, e
		}
		if cursors[cursor] {
			return nil, ErrProvider
		}
		cursors[cursor] = true
		// Keep enforcing the chosen-folder boundary during larger paged reads.
		if _, e = c.beneath(ctx, folder); e != nil {
			return nil, e
		}
		resp, err = c.graphGET(ctx, address)
		if err != nil {
			return nil, err
		}
	}
	after, err := c.beneath(ctx, folder)
	if err != nil {
		return nil, err
	}
	if after.Folder == nil || before.ETag != after.ETag || before.CTag != after.CTag {
		return nil, ErrChanged
	}
	return results, nil
}

// Download validates ancestry before the content request and again before
// handing off bytes. This is not an atomic operation at the provider.
func (c *Client) Download(ctx context.Context, id string) (Download, error) {
	return c.downloadChecked(ctx, id, "", "")
}

func (c *Client) downloadChecked(ctx context.Context, id, folder, revision string) (Download, error) {
	return c.downloadCheckedSelection(ctx, id, folder, revision, nil)
}

func (c *Client) downloadCheckedSelection(ctx context.Context, id, folder, revision string, selected *Entry) (Download, error) {
	before, err := c.beneath(ctx, id)
	if err != nil {
		return Download{}, err
	}
	if before.File == nil {
		return Download{}, ErrOutsideFolder
	}
	if before.Size == nil || *before.Size < 0 || *before.Size > maxDownloadBytes {
		return Download{}, ErrLimit
	}
	if before.ETag == "" {
		return Download{}, ErrProvider
	}
	if folder != "" && (before.Parent.ID != folder || exportRevision(before.ETag) != revision) {
		return Download{}, ErrChanged
	}
	if selected != nil && (before.Name != selected.Name || *before.Size != selected.Size) {
		return Download{}, ErrChanged
	}
	resp, err := c.get(ctx, id, "/content")
	if err != nil {
		return Download{}, err
	}
	location := resp.Header.Get("Location")
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return Download{}, ErrProvider
	}
	target, err := httpsURL(location)
	if err != nil || !strings.EqualFold(target.Host, c.downloadOrigin) || target.EscapedPath() == "" {
		return Download{}, ErrProvider
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return Download{}, ErrProvider
	}
	req.Header.Set("Accept-Encoding", "identity")
	if !scheduledRequestAllowed(ctx) {
		return Download{}, ErrDisconnected
	}
	content, err := c.download.Do(req)
	if err != nil {
		return Download{}, ErrProvider
	}
	defer content.Body.Close()
	if content.StatusCode != http.StatusOK || (content.ContentLength >= 0 && content.ContentLength != *before.Size) || (content.Header.Get("Content-Encoding") != "" && content.Header.Get("Content-Encoding") != "identity") {
		return Download{}, ErrProvider
	}
	data, err := boundedRead(content.Body, *before.Size)
	if err != nil {
		return Download{}, err
	}
	if int64(len(data)) != *before.Size {
		return Download{}, ErrChanged
	}
	after, err := c.beneath(ctx, id)
	if err != nil {
		return Download{}, err
	}
	if after.ETag != before.ETag || after.Size == nil || *after.Size != *before.Size || after.File == nil || after.Name != before.Name || (folder != "" && after.Parent.ID != folder) {
		return Download{}, ErrChanged
	}
	return Download{Name: after.Name, Bytes: data}, nil
}
