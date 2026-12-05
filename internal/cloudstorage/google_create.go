package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
)

var errGoogleCreateUnknown = errors.New("google drive create outcome is unconfirmed; inspect the existing operation ID")

const googleUploadMime = "application/octet-stream"

// googleCreateAttempt identifies the result by ID rather than by filename. Drive
// does not enforce unique names, and drive.file cannot prove a name is absent.
type googleCreateAttempt struct {
	ID, Parent, Name, SHA256 string
	Bytes                    int
}

func validGoogleCreateName(name string) bool {
	return safeName(name) && len(name) <= 200 && strings.TrimSpace(name) == name &&
		name != "." && name != ".." && !strings.ContainsAny(name, "/\\")
}

func (c *GooglePickerCatalog) googleCreateFolder(ctx context.Context) error {
	r, err := c.get(ctx, "/"+c.folder, url.Values{"fields": {"id,name,mimeType,version,trashed,capabilities(canAddChildren)"}})
	if err != nil {
		return err
	}
	var folder struct {
		googleEntry
		Capabilities struct {
			CanAddChildren *bool `json:"canAddChildren"`
		} `json:"capabilities"`
	}
	if readJSON(r, &folder) != nil || !validGoogleEntry(folder.googleEntry) || folder.ID != c.folder ||
		folder.MIME != googleFolder || folder.Capabilities.CanAddChildren == nil || !*folder.Capabilities.CanAddChildren {
		return ErrScope
	}
	return nil
}

// googlePrepareCreate allocates an ID but does not send file data. The invoking
// workflow must durably reserve this tuple under an explicit approval before
// transmitting the file, and must not create a new ID for an uncertain job.
func (c *GooglePickerCatalog) googlePrepareCreate(ctx context.Context, name string, data []byte) (googleCreateAttempt, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleCreateName(name) || len(data) > maxBinary {
		return googleCreateAttempt{}, ErrInvalid
	}
	if err := c.googleCreateFolder(ctx); err != nil {
		return googleCreateAttempt{}, err
	}
	r, err := c.get(ctx, "/generateIds", url.Values{"space": {"drive"}, "count": {"1"}, "type": {"files"}})
	if err != nil {
		return googleCreateAttempt{}, err
	}
	var out struct {
		IDs   []string `json:"ids"`
		Space string   `json:"space"`
		Kind  string   `json:"kind"`
	}
	if readJSON(r, &out) != nil || len(out.IDs) != 1 || !providerID.MatchString(out.IDs[0]) ||
		out.IDs[0] == c.folder || out.IDs[0] == "root" || out.Space != "drive" || out.Kind != "drive#generatedIds" {
		return googleCreateAttempt{}, ErrProvider
	}
	sum := sha256.Sum256(data)
	return googleCreateAttempt{out.IDs[0], c.folder, name, hex.EncodeToString(sum[:]), len(data)}, nil
}

func (c *GooglePickerCatalog) validGoogleAttempt(a googleCreateAttempt) bool {
	return providerID.MatchString(a.ID) && a.ID != "root" && a.ID != c.folder && a.Parent == c.folder &&
		validGoogleCreateName(a.Name) && a.Bytes >= 0 && a.Bytes <= maxBinary && validLowerSHA256(a.SHA256)
}

func validLowerSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// googleSendCreate does not update an existing file, retry, or dispatch a
// background operation. Its caller checks current consent and durability after
// the network preflight and immediately before the one permitted POST.
func (c *GooglePickerCatalog) googleSendCreate(ctx context.Context, a googleCreateAttempt, data []byte, authorize func(context.Context) error) error {
	sum := sha256.Sum256(data)
	if ctx == nil || ctx.Err() != nil || authorize == nil || !c.validGoogleAttempt(a) ||
		a.Bytes != len(data) || a.SHA256 != hex.EncodeToString(sum[:]) {
		return ErrInvalid
	}
	if err := c.googleCreateFolder(ctx); err != nil {
		return err
	}

	var content bytes.Buffer
	defer func() { clear(content.Bytes()) }()
	mp := multipart.NewWriter(&content)
	meta := struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Parents  []string `json:"parents"`
		MimeType string   `json:"mimeType"`
	}{a.ID, a.Name, []string{a.Parent}, googleUploadMime}
	part, err := mp.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/json; charset=UTF-8"}})
	if err != nil || json.NewEncoder(part).Encode(meta) != nil {
		return ErrInvalid
	}
	part, err = mp.CreatePart(textproto.MIMEHeader{"Content-Type": {googleUploadMime}})
	if err != nil {
		return ErrInvalid
	}
	if _, err := part.Write(data); err != nil || mp.Close() != nil {
		return ErrInvalid
	}

	q := url.Values{"uploadType": {"multipart"}, "fields": {googleFields}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/upload/drive/v3/files?"+q.Encode(), bytes.NewReader(content.Bytes()))
	if err != nil {
		return ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "multipart/related; boundary="+mp.Boundary())
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Encoding", "identity")
	if err := authorize(ctx); err != nil || ctx.Err() != nil {
		return ErrScope
	}
	r, err := c.http.Do(req)
	if err != nil {
		return errGoogleCreateUnknown
	}
	var entry googleEntry
	if r.StatusCode == http.StatusCreated {
		r.StatusCode = http.StatusOK
	}
	if readJSON(r, &entry) != nil || entry.ID != a.ID || entry.Name != a.Name || !validGoogleEntry(entry) || !c.exactParent(entry) {
		return errGoogleCreateUnknown
	}
	return nil
}

// googleReadCreateReceipt is read-only reconciliation for the exact reserved
// ID, with byte readback; it never searches by name or issues the create again.
func (c *GooglePickerCatalog) googleReadCreateReceipt(ctx context.Context, a googleCreateAttempt) (Entry, error) {
	if ctx == nil || ctx.Err() != nil || !c.validGoogleAttempt(a) {
		return Entry{}, ErrInvalid
	}
	got, err := c.Download(ctx, a.ID)
	defer clear(got.Data)
	if err != nil || got.Entry.ID != a.ID || got.Entry.Name != a.Name || got.Entry.Kind != KindBinary ||
		got.Entry.Bytes != int64(a.Bytes) || got.SHA256 != a.SHA256 {
		return Entry{}, errGoogleCreateUnknown
	}
	return got.Entry, nil
}
