package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// Aliyun Drive Personal catalog shared by distinct owned-test and official read adapters.
type alipanReadContract struct {
	api, content, token, drive, folder string
	clock                              func() time.Time
	http                               *http.Client
	pinnedBody                         *http.Client // only the official read adapter has a separate public-origin body client
	ownedWrite                         bool
	owner, expectedAccount             string
	folderRoot                         string
	folderChain                        []Entry
}

type alipanFile struct {
	Drive   string `json:"drive_id"`
	ID      string `json:"file_id"`
	Parent  string `json:"parent_file_id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Size    *int64 `json:"size"`
	Updated string `json:"updated_at"`
	Hash    string `json:"content_hash"`
}

var _ BinaryReader = (*alipanReadContract)(nil)

func (*alipanReadContract) String() string     { return "[Aliyun Drive Personal contract redacted]" }
func (c *alipanReadContract) GoString() string { return c.String() }
func (*alipanReadContract) Features() Features {
	return Features{Catalog: true} // No provider-backed SHA-256 has been established.
}

func newAlipanReadContract(api, content, token, drive, folder string, tr http.RoundTripper, clock func() time.Time) (*alipanReadContract, error) {
	a, e := httpsOrigin(api)
	b, f := httpsOrigin(content)
	if e != nil || f != nil || a == b || tr == nil || clock == nil || len(token) > 16384 || !bearer.MatchString(token) ||
		!providerID.MatchString(drive) || !providerID.MatchString(folder) || folder == "root" {
		return nil, ErrInvalid
	}
	return &alipanReadContract{api: a, content: b, token: token, drive: drive, folder: folder, clock: clock, http: providerHTTP(tr)}, nil
}

func (c *alipanReadContract) call(ctx context.Context, method, p string, in, out any) error {
	var body *bytes.Reader
	if in == nil {
		body = bytes.NewReader(nil)
	} else {
		b, e := json.Marshal(in)
		if e != nil {
			return ErrInvalid
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, c.api+p, body)
	if e != nil {
		return ErrInvalid
	}
	req.GetBody = nil // Never replay a credentialed request with a body.
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.pinnedBody != nil && !officialAlipanReadAllowed(ctx) {
		return ErrScope
	}
	resp, e := c.http.Do(req)
	if e != nil {
		return ErrProvider
	}
	return readJSON(resp, out)
}

func (c *alipanReadContract) grantIdentity(ctx context.Context) (string, error) {
	var grant struct {
		ID     string `json:"id"`
		Scopes []struct {
			Scope string `json:"scope"`
		} `json:"scopes"`
	}
	if err := c.call(ctx, http.MethodGet, "/oauth/users/scopes", nil, &grant); err != nil {
		return "", err
	}
	if !providerID.MatchString(grant.ID) || (c.owner != "" && grant.ID != c.owner) || (c.pinnedBody != nil && c.expectedAccount != "" && grant.ID != c.expectedAccount) {
		return "", ErrScope
	}
	scopes := map[string]bool{}
	for _, row := range grant.Scopes {
		if (row.Scope != "user:base" && row.Scope != "file:all:read" && !(c.ownedWrite && row.Scope == "file:all:write")) || scopes[row.Scope] {
			return "", ErrScope
		}
		scopes[row.Scope] = true
	}
	if !scopes["user:base"] || !scopes["file:all:read"] || c.ownedWrite != scopes["file:all:write"] {
		return "", ErrScope
	}
	var summary struct {
		User     string `json:"user_id"`
		Default  string `json:"default_drive_id"`
		Resource string `json:"resource_drive_id"`
		Backup   string `json:"backup_drive_id"`
	}
	if err := c.call(ctx, http.MethodPost, "/adrive/v1.0/user/getDriveInfo", nil, &summary); err != nil {
		return "", err
	}
	if summary.User != grant.ID || (c.expectedAccount != "" && grant.ID != c.expectedAccount) || !providerID.MatchString(summary.Default) ||
		(c.drive != summary.Default && c.drive != summary.Resource && c.drive != summary.Backup) {
		return "", ErrScope
	}
	return grant.ID, nil
}

func (c *alipanReadContract) checkGrant(ctx context.Context) error {
	if _, e := c.grantIdentity(ctx); e != nil {
		return e
	}
	if c.pinnedBody != nil {
		var root alipanFile
		if err := c.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/get", map[string]string{"drive_id": c.drive, "file_id": c.folder}, &root); err != nil {
			return err
		}
		if root.Drive != c.drive || root.ID != c.folder || root.Type != "folder" || !providerID.MatchString(root.Parent) || root.Parent == root.ID {
			return ErrScope
		}
	}
	return c.checkFolderChain(ctx)
}

func (c *alipanReadContract) project(f alipanFile) (Entry, error) {
	if f.Drive != c.drive || f.Parent != c.folder || !providerID.MatchString(f.ID) || f.ID == c.folder || f.ID == "root" ||
		!safeName(f.Name) || strings.ContainsAny(f.Name, "/\\") || f.Name == "." || f.Name == ".." {
		return Entry{}, ErrScope
	}
	if len(c.folderChain) > 0 {
		if f.ID == c.folderRoot {
			return Entry{}, ErrScope
		}
		for _, ancestor := range c.folderChain {
			if f.ID == ancestor.ID {
				return Entry{}, ErrScope
			}
		}
	}
	entry := Entry{ID: f.ID, Name: f.Name}
	if f.Updated != "" {
		if _, e := time.Parse(time.RFC3339Nano, f.Updated); e != nil {
			return Entry{}, ErrIncomplete
		}
		entry.Version = f.Updated
	}
	switch f.Type {
	case "folder":
		entry.Kind = KindFolder
	case "file":
		if f.Size == nil || *f.Size < 0 {
			return Entry{}, ErrIncomplete
		}
		entry.Kind, entry.Bytes = KindBinary, *f.Size
		if c.pinnedBody != nil {
			// The provider hash is a version signal, not a security proof.
			// Missing metadata is display-only; do not enable a transfer.
			entry.Version = ""
			digest, err := hex.DecodeString(f.Hash)
			if err == nil && len(digest) == sha1.Size && f.Updated != "" {
				identity, _ := json.Marshal([]string{c.expectedAccount, f.Drive, f.Parent, f.ID, f.Name, f.Updated, hex.EncodeToString(digest)})
				version := sha256.Sum256(identity)
				entry.Version = "ali-v1." + hex.EncodeToString(version[:])
			}
		}
	default:
		return Entry{}, ErrIncomplete
	}
	return entry, nil
}

func (c *alipanReadContract) List(ctx context.Context) (Catalog, error) {
	if c.pinnedBody == nil {
		return c.scan(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	before, err := c.scan(ctx)
	if err != nil {
		return Catalog{}, err
	}
	after, err := c.scan(ctx)
	if err != nil || ctx.Err() != nil || !sameOfficialAlipanRoster(before.Entries, after.Entries) {
		return Catalog{}, ErrIncomplete
	}
	return after, nil
}

// Each scan already rejects repeated IDs and out-of-directory rows. The
// provider's page order is not a revision: compare all reviewed Entry fields
// by ID, but retain the second successful scan's order for callers.
func sameOfficialAlipanRoster(before, after []Entry) bool {
	if len(before) != len(after) {
		return false
	}
	byID := make(map[string]Entry, len(before))
	for _, row := range before {
		byID[row.ID] = row
	}
	for _, row := range after {
		if original, ok := byID[row.ID]; !ok || original != row {
			return false
		}
	}
	return true
}

func (c *alipanReadContract) scan(ctx context.Context) (Catalog, error) {
	if e := c.checkGrant(ctx); e != nil {
		return Catalog{}, e
	}
	request := struct {
		Drive  string `json:"drive_id"`
		Folder string `json:"parent_file_id"`
		Limit  int    `json:"limit"`
		Marker string `json:"marker,omitempty"`
	}{Drive: c.drive, Folder: c.folder, Limit: 100}
	out := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{}}
	markers, ids := map[string]bool{}, map[string]bool{}
	for n := 0; n < maxCatalogPages; n++ {
		var page struct {
			Items []alipanFile `json:"items"`
			Next  string       `json:"next_marker"`
		}
		if e := c.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/list", request, &page); e != nil {
			return Catalog{}, e
		}
		if page.Items == nil || len(page.Items) > request.Limit {
			return Catalog{}, ErrIncomplete
		}
		for _, row := range page.Items {
			x, e := c.project(row)
			if e != nil || ids[x.ID] {
				return Catalog{}, ErrIncomplete
			}
			ids[x.ID] = true
			out.Entries = append(out.Entries, x)
		}
		if page.Next == "" {
			if len(c.folderChain) > 0 || c.pinnedBody != nil {
				if err := c.checkGrant(ctx); err != nil {
					return Catalog{}, err
				}
			}
			return out, nil
		}
		if !safeCursor(page.Next) || markers[page.Next] {
			return Catalog{}, ErrIncomplete
		}
		markers[page.Next] = true
		request.Marker = page.Next
	}
	return Catalog{}, ErrIncomplete
}

func (c *alipanReadContract) file(ctx context.Context, id string) (alipanFile, Entry, error) {
	var f alipanFile
	e := c.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/get", map[string]string{"drive_id": c.drive, "file_id": id}, &f)
	if e != nil {
		return f, Entry{}, e
	}
	x, e := c.project(f)
	if e != nil || x.ID != id || x.Kind != KindBinary {
		return f, Entry{}, ErrScope
	}
	return f, x, nil
}

func (c *alipanReadContract) Download(ctx context.Context, id string) (Download, error) {
	return c.download(ctx, id, nil)
}

func (c *alipanReadContract) download(ctx context.Context, id string, expected *alipanUploadIntent) (Download, error) {
	return c.downloadChecked(ctx, id, expected, nil)
}

func (c *alipanReadContract) downloadChecked(ctx context.Context, id string, expected *alipanUploadIntent, entry *Entry) (Download, error) {
	if !providerID.MatchString(id) || id == "root" {
		return Download{}, ErrInvalid
	}
	if e := c.checkGrant(ctx); e != nil {
		return Download{}, e
	}
	f, x, e := c.file(ctx, id)
	if e != nil {
		return Download{}, e
	}
	if entry != nil && x != *entry {
		return Download{}, ErrScope
	}
	if expected != nil && (f.Drive != expected.Drive || f.Parent != expected.Parent || x.Name != expected.Name || x.Bytes != int64(expected.Size)) {
		return Download{}, ErrScope
	}
	if c.pinnedBody != nil {
		checksum, err := hex.DecodeString(f.Hash)
		if err != nil || len(checksum) != sha1.Size || x.Version == "" {
			return Download{}, ErrIncomplete
		}
	}
	if x.Bytes > maxBinary {
		return Download{}, ErrUnsupported
	}
	var locator struct {
		URL        string `json:"url"`
		Expiration string `json:"expiration"`
		Method     string `json:"method"`
	}
	if e = c.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/getDownloadUrl", map[string]any{"drive_id": c.drive, "file_id": id, "expire_sec": 120}, &locator); e != nil {
		return Download{}, e
	}
	if len(locator.URL) > 8192 {
		return Download{}, ErrScope
	}
	u, e := url.Parse(locator.URL)
	expires, t := time.Parse(time.RFC3339Nano, locator.Expiration)
	now := c.clock()
	if e != nil || t != nil || locator.Method != "GET" || !expires.After(now) || expires.After(now.Add(15*time.Minute)) ||
		u.Scheme+"://"+u.Host != c.content || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		u.Path == "" || u.RawPath != "" || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, "\\") {
		return Download{}, ErrScope
	}
	signed, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Download{}, ErrScope
	}
	if strings.Contains(u.Path, c.token) {
		return Download{}, ErrScope
	}
	for k, vals := range signed {
		if strings.EqualFold(k, "access_token") || strings.EqualFold(k, "authorization") || strings.Contains(k, c.token) {
			return Download{}, ErrScope
		}
		for _, v := range vals {
			if strings.Contains(v, c.token) {
				return Download{}, ErrScope
			}
		}
	}
	if len(c.folderChain) > 0 || c.pinnedBody != nil {
		if err := c.checkGrant(ctx); err != nil {
			return Download{}, err
		}
		before, current, err := c.file(ctx, id)
		if err != nil || current != x || before.Hash != f.Hash {
			return Download{}, ErrScope
		}
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return Download{}, ErrProvider
	}
	req.Header.Set("Accept-Encoding", "identity")
	bodyClient := c.http
	if c.pinnedBody != nil {
		// The account, directory and exact file checks above may outlive
		// the signed URL. Never dispatch it or refresh it implicitly.
		if !officialAlipanReadAllowed(ctx) || !c.clock().Before(expires) {
			return Download{}, ErrScope
		}
		bodyClient = c.pinnedBody
	}
	resp, e := bodyClient.Do(req)
	if e != nil {
		return Download{}, ErrProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != x.Bytes) ||
		(resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return Download{}, ErrProvider
	}
	b, e := bounded(resp.Body, x.Bytes)
	if e != nil || int64(len(b)) != x.Bytes {
		clear(b)
		return Download{}, ErrIncomplete
	}
	if c.pinnedBody != nil {
		sum := sha1.Sum(b)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), f.Hash) {
			clear(b)
			return Download{}, ErrIncomplete
		}
	}
	resp.Body.Close()
	after, y, e := c.file(ctx, id)
	if e != nil || x != y || f.Hash != after.Hash || c.checkGrant(ctx) != nil || ctx.Err() != nil {
		clear(b)
		return Download{}, ErrIncomplete
	}
	d := sha256.Sum256(b)
	return Download{Entry: x, Data: b, SHA256: hex.EncodeToString(d[:])}, nil
}
