package onedrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrUploadConflict    = errors.New("onedrive already has an item with that name")
	ErrUploadUnconfirmed = errors.New("onedrive upload outcome could not be confirmed; do not replay automatically")
	ErrUploadInvalid     = errors.New("invalid OneDrive file upload")
)

type CreatedFile struct {
	Historical bool
	ID         string
	Name       string
	SHA256     string
	Size       int64
}

// CreateOnlyUploader consumes a separately approved write grant; it has no
// access to OAuth connection or refresh. The scope client keeps the original
// read grant and approved ancestry. There is no replace/delete method.
type CreateOnlyUploader struct {
	scope             *Client
	token, uploadHost string
	signed            *http.Client
}

// NewCreateOnlyUploader is a protocol adapter, not capability admission.
// Callers must separately authorize and bind a dedicated Files.ReadWrite
// consent to the same authenticated account, drive and selected scope.
func NewCreateOnlyUploader(scope *Client, writeToken, uploadOrigin string, tr http.RoundTripper) (*CreateOnlyUploader, error) {
	u, e := httpsURL(uploadOrigin)
	if scope == nil || e != nil || u.EscapedPath() != "" || u.RawQuery != "" || u.ForceQuery || len(writeToken) > 16384 || !tokenPattern.MatchString(writeToken) || writeToken == scope.token {
		return nil, ErrUploadInvalid
	}
	graph, _ := url.Parse(scope.graphBase)
	if strings.EqualFold(graph.Host, u.Host) {
		return nil, ErrUploadInvalid
	}
	if tr == nil {
		tr = &http.Transport{ForceAttemptHTTP2: true}
	}
	return &CreateOnlyUploader{scope: scope, token: writeToken, uploadHost: u.Host, signed: &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func validNewName(name string) bool {
	if !utf8.ValidString(name) || len(name) < 1 || len(name) > 240 || name != strings.TrimSpace(name) || strings.HasSuffix(name, ".") || strings.ContainsAny(name, `"/\:*<>?|`) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return false
		}
	}
	return true
}

func (u *CreateOnlyUploader) checkedFolder(ctx context.Context, id string) error {
	current, e := u.scope.beneath(ctx, id)
	if e != nil {
		return e
	}
	if current.Folder == nil {
		return ErrOutsideFolder
	}
	return nil
}

func confirmedUploadNameConflict(resp *http.Response) bool {
	if resp.StatusCode != http.StatusConflict {
		return false
	}
	payload, e := boundedRead(resp.Body, 4096)
	if e != nil {
		return false
	}
	envelope, e := identityObject(payload)
	if e != nil {
		return false
	}
	body, e := identityObject(envelope["error"])
	return e == nil && identityString(body, "code") == "nameAlreadyExists"
}

func (u *CreateOnlyUploader) createSession(ctx context.Context, folder, name string) (*url.URL, time.Time, error) {
	resource := u.scope.graphBase + "/drives/" + u.scope.drive + "/items/" + folder + ":/" + url.PathEscape(name) + ":/createUploadSession"
	type info struct {
		Name     string `json:"name"`
		Conflict string `json:"@microsoft.graph.conflictBehavior"`
	}
	payload, e := json.Marshal(struct {
		Item        info `json:"item"`
		DeferCommit bool `json:"deferCommit"`
	}{Item: info{Name: name, Conflict: "fail"}})
	if e != nil {
		return nil, time.Time{}, ErrUploadInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, resource, bytes.NewReader(payload))
	if e != nil {
		return nil, time.Time{}, ErrUploadInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+u.token)
	if !pairMutationAllowed(ctx) {
		return nil, time.Time{}, ErrDisconnected
	}
	peer, e := u.scope.graph.Do(req)
	if e != nil {
		return nil, time.Time{}, ErrProvider
	}
	if scheduledRequestStrict(ctx) && (peer.StatusCode == http.StatusUnauthorized || peer.StatusCode == http.StatusForbidden) {
		peer.Body.Close()
		return nil, time.Time{}, ErrProviderGrant
	}
	if peer.StatusCode == http.StatusConflict {
		known := confirmedUploadNameConflict(peer)
		peer.Body.Close()
		if known {
			return nil, time.Time{}, ErrUploadConflict
		}
		return nil, time.Time{}, ErrUploadUnconfirmed
	}
	var ticket struct {
		URL     string    `json:"uploadUrl"`
		Expires time.Time `json:"expirationDateTime"`
	}
	if e = readJSON(peer, &ticket); e != nil {
		return nil, time.Time{}, e
	}
	if len(ticket.URL) > 8192 || !time.Now().Before(ticket.Expires) {
		return nil, time.Time{}, ErrProvider
	}
	target, e := httpsURL(ticket.URL)
	if e != nil || !strings.EqualFold(target.Host, u.uploadHost) || target.EscapedPath() == "" {
		return nil, time.Time{}, ErrProvider
	}
	return target, ticket.Expires, nil
}

// Create sends a single bounded upload range for a new file. It does not
// retry signed writes after dispatch. A missing or inconsistent receipt never
// grants permission to repeat: the caller must first reconcile the outcome.
func (u *CreateOnlyUploader) Create(ctx context.Context, folder, name string, data []byte) (CreatedFile, error) {
	if !validNewName(name) || len(data) == 0 || len(data) > maxDownloadBytes || !idPattern.MatchString(folder) {
		return CreatedFile{}, ErrUploadInvalid
	}
	if e := u.checkedFolder(ctx, folder); e != nil {
		return CreatedFile{}, e
	}
	ticket, expiry, e := u.createSession(ctx, folder, name)
	if e != nil {
		return CreatedFile{}, e
	}
	if e = u.checkedFolder(ctx, folder); e != nil {
		return CreatedFile{}, e
	}
	if !time.Now().Before(expiry) {
		return CreatedFile{}, ErrProvider
	}
	one, done := context.WithDeadline(ctx, expiry)
	defer done()
	req, e := http.NewRequestWithContext(one, http.MethodPut, ticket.String(), bytes.NewReader(data))
	if e != nil {
		return CreatedFile{}, ErrProvider
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(data)-1, len(data)))
	// Avoid a replay body on preauthenticated provider writes.
	req.GetBody = nil
	if !pairMutationAllowed(one) {
		return CreatedFile{}, ErrDisconnected
	}
	resp, e := u.signed.Do(req)
	if e != nil {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	defer resp.Body.Close()
	if confirmedUploadNameConflict(resp) {
		return CreatedFile{}, ErrUploadConflict
	}
	if resp.StatusCode != http.StatusCreated {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	raw, e := boundedRead(resp.Body, maxMetadataBytes)
	if e != nil {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	var committed item
	if json.Unmarshal(raw, &committed) != nil || !u.scope.ordinary(committed) || committed.File == nil || committed.Name != name || committed.Parent.ID != folder || committed.ETag == "" || committed.Size == nil || *committed.Size != int64(len(data)) {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	matches := func() bool {
		fresh, e := u.scope.beneath(ctx, committed.ID)
		return e == nil && fresh.File != nil && fresh.Name == name && fresh.Parent.ID == folder && fresh.ETag == committed.ETag && fresh.Size != nil && *fresh.Size == int64(len(data))
	}
	if !matches() {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	hash := sha256.Sum256(data)
	verified, e := u.scope.Download(ctx, committed.ID)
	if e != nil || verified.Name != name || sha256.Sum256(verified.Bytes) != hash || !matches() {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	return CreatedFile{ID: committed.ID, Name: name, SHA256: hex.EncodeToString(hash[:]), Size: int64(len(data))}, nil
}
