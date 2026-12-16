package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const official115Download = "/open/ufile/downurl"
const official115FilesOrigin = "https://proapi.115.com"

var official115Pick = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func validOfficial115DownloadOrigin(raw string) (string, error) {
	return validPinnedDownloadOrigin(raw, official115FilesOrigin, "https://passportapi.115.com", "https://qrcodeapi.115.com")
}

func official115ValidSHA1(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha1.Size
}

func (c *official115Catalog) Download(ctx context.Context, id string) (Download, error) {
	return c.download(ctx, id, nil)
}

// Imports and scheduled reads must reject a changed selection before
// requesting a link, even when the provider reuses the same file ID.
func (c *official115Catalog) download(ctx context.Context, id string, reviewed *Entry) (Download, error) {
	if !official115ReadAllowed(ctx) || c.content == nil || !official115ID.MatchString(id) || id == "0" {
		return Download{}, ErrScope
	}
	before, err := c.scan(ctx)
	if err != nil {
		return Download{}, err
	}
	i := slices.IndexFunc(before, func(row official115TrackedEntry) bool { return row.ID == id })
	if i < 0 {
		return Download{}, ErrScope
	}
	row := before[i]
	if reviewed != nil && row.Entry != *reviewed {
		return Download{}, ErrIncomplete
	}
	if row.Kind != KindBinary || row.Bytes < 0 || row.Bytes > maxBinary || !official115Pick.MatchString(row.pick) || !official115ValidSHA1(row.sha1) {
		return Download{}, ErrScope
	}
	signed, err := c.signedDownload(ctx, row)
	if err != nil {
		return Download{}, err
	}
	// Recheck membership after the signed-link lookup, before any byte request.
	confirmed, err := c.scan(ctx)
	if errors.Is(err, ErrOfficial115Grant) {
		return Download{}, err
	}
	if err != nil || !slices.Equal(before, confirmed) {
		return Download{}, ErrIncomplete
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, signed, nil)
	if err != nil {
		return Download{}, ErrScope
	}
	req.Header.Set("Accept-Encoding", "identity")
	if !official115ReadAllowed(ctx) {
		return Download{}, ErrScope
	}
	response, err := c.content.Do(req)
	if err != nil {
		return Download{}, ErrProvider
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || (response.ContentLength != -1 && response.ContentLength != row.Bytes) ||
		response.Header.Get("Content-Encoding") != "" {
		return Download{}, ErrIncomplete
	}
	data, err := bounded(response.Body, row.Bytes)
	if err != nil || int64(len(data)) != row.Bytes {
		clear(data)
		return Download{}, ErrIncomplete
	}
	sum := sha1.Sum(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), row.sha1) {
		clear(data)
		return Download{}, ErrIncomplete
	}
	after, err := c.scan(ctx)
	if errors.Is(err, ErrOfficial115Grant) {
		clear(data)
		return Download{}, err
	}
	if err != nil || !official115ReadAllowed(ctx) || !slices.Equal(before, after) {
		clear(data)
		return Download{}, ErrIncomplete
	}
	digest := sha256.Sum256(data)
	return Download{Entry: row.Entry, Data: data, SHA256: hex.EncodeToString(digest[:])}, nil
}

func (c *official115Catalog) signedDownload(ctx context.Context, row official115TrackedEntry) (string, error) {
	if !official115ReadAllowed(ctx) {
		return "", ErrScope
	}
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	if errors.Join(m.WriteField("pick_code", row.pick), m.Close()) != nil {
		return "", ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, official115FilesOrigin+official115Download, &body)
	if err != nil {
		return "", ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", m.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", ErrProvider
	}
	var out struct {
		State *bool `json:"state"`
		Code  *int  `json:"code"`
		Errno *int  `json:"errno"`
		Data  map[string]struct {
			Name  string `json:"file_name"`
			Bytes *int64 `json:"file_size"`
			Pick  string `json:"pick_code"`
			SHA1  string `json:"sha1"`
			Link  struct {
				URL string `json:"url"`
			} `json:"url"`
		} `json:"data"`
	}
	if err := readOfficial115Metadata(resp, &out); err != nil {
		return "", err
	}
	if out.State == nil || !*out.State || out.Code == nil || *out.Code != 0 ||
		(out.Errno != nil && *out.Errno != 0) || len(out.Data) != 1 {
		return "", ErrProvider
	}
	file, ok := out.Data[row.ID]
	if !ok || file.Name != row.Name || file.Bytes == nil || *file.Bytes != row.Bytes || file.Pick != row.pick ||
		!strings.EqualFold(file.SHA1, row.sha1) || len(file.Link.URL) > 8192 {
		return "", ErrIncomplete
	}
	u, err := url.Parse(file.Link.URL)
	if err != nil || u.Scheme+"://"+u.Host != c.contentOrigin || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || u.Path == "" || u.RawQuery == "" {
		return "", ErrScope
	}
	return u.String(), nil
}
