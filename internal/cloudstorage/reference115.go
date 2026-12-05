package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Reference115Provider is an owned, loopback-only contract. No actual 115
// OAuth, listing or download parameters are assumed or sent to the provider.
const Reference115Provider = "115-reference"
const Reference115Callback = "/api/cloud-storage/115-reference/oauth/callback"
const reference115Purpose = "owned-directory-read"

var Err115Unavailable = errors.New("reference directory temporarily unavailable")
var Err115Expired = errors.New("reference directory grant expired")

type Reference115 struct {
	*BrowserConnection
	journal reference115AttemptJournal
}

type reference115Read struct {
	api, bytes, folder, token string
	http                      *http.Client
}

type reference115Row struct {
	ID       string `json:"id"`
	Parent   string `json:"parent"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Revision string `json:"revision"`
	Bytes    int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

func (r reference115Row) entry() Entry {
	return Entry{ID: r.ID, Name: r.Name, Kind: r.Kind, Version: r.Revision, Bytes: r.Bytes}
}
func (r reference115Row) valid(folder string) bool {
	if r.Parent != folder || !providerID.MatchString(r.ID) || !providerID.MatchString(r.Revision) ||
		!safeName(r.Name) || strings.TrimSpace(r.Name) != r.Name || strings.ContainsAny(r.Name, "/\\") || r.Name == "." || r.Name == ".." {
		return false
	}
	switch r.Kind {
	case KindFolder:
		return r.Bytes == 0 && r.SHA256 == ""
	case KindBinary:
		d, e := hex.DecodeString(r.SHA256)
		return e == nil && len(d) == sha256.Size && strings.ToLower(r.SHA256) == r.SHA256 && r.Bytes >= 0
	default:
		return false
	}
}
func reference115Loopback(u *url.URL, path string) bool {
	if u == nil || !isFixedHTTPSPath(u, path) || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return false
	}
	port, e := strconv.Atoi(u.Port())
	return e == nil && port >= 1024 && port <= 65535
}

// Reference115OwnedWriter can be supplied only by the isolated harness.
type Reference115OwnedWriter struct{ Directory, Identity, Profile, Fingerprint string }

func NewReference115(api, media, callback, folder string, tr http.RoundTripper, write ...Reference115OwnedWriter) (*Reference115, error) {
	a, e := url.Parse(api)
	b, be := url.Parse(media)
	c, ce := url.Parse(callback)
	if e != nil || be != nil || ce != nil || !reference115Loopback(a, "") || !reference115Loopback(b, "") || !reference115Loopback(c, Reference115Callback) ||
		a.Port() == b.Port() || a.Port() == c.Port() || b.Port() == c.Port() || !providerID.MatchString(folder) || tr == nil {
		return nil, ErrInvalid
	}
	var journal reference115AttemptJournal
	var writerProfile, writerFingerprint string
	scope := reference115Purpose
	if len(write) > 1 {
		return nil, ErrInvalid
	}
	if len(write) == 1 {
		w := write[0]
		journal, e = openReference115Journal(w.Directory, w.Identity, w.Profile, w.Fingerprint)
		if e != nil {
			return nil, e
		}
		writerProfile, writerFingerprint = w.Profile, w.Fingerprint
		scope += " owned-directory-create"
	}
	httpClient := providerHTTP(tr)
	base := &BrowserConnection{provider: Reference115Provider, folder: folder, clock: time.Now, referenceOrigin: api}
	base.reader = func(t string) (BinaryReader, error) {
		if len(t) > 4096 || !bearer.MatchString(t) {
			return nil, ErrScope
		}
		return &reference115Read{api, media, folder, t, httpClient}, nil
	}
	base.open = func(owner string, now time.Time) (string, *regionalConsent, error) {
		state, challenge, proof, e := newRegionalConsent(Reference115Provider, owner, now, true)
		if e != nil {
			return "", nil, e
		}
		v := url.Values{"state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "redirect_uri": {callback}, "scope": {scope}, "folder": {folder}}
		return api + "/owned-reference/115/consent?" + v.Encode(), proof, nil
	}
	base.exchange = func(ctx context.Context, proof *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
		if proof == nil || !providerID.MatchString(code) {
			return ephemeralGoogleGrant{}, ErrScope
		}
		verifier, ok := proof.consume(Reference115Provider, owner, state, now)
		if !ok || verifier == "" {
			return ephemeralGoogleGrant{}, ErrScope
		}
		v := url.Values{"code": {code}, "verifier": {verifier}, "callback": {callback}, "folder": {folder}}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, api+"/owned-reference/115/exchange", strings.NewReader(v.Encode()))
		if e != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, e := httpClient.Do(req)
		if e != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		var output struct {
			Token   string `json:"token"`
			Account string `json:"account"`
			Folder  string `json:"folder"`
			Scope   string `json:"scope"`
			Seconds int    `json:"seconds"`
		}
		if readJSON(res, &output) != nil || output.Folder != folder || output.Scope != scope || output.Seconds < 1 || output.Seconds > 900 ||
			len(output.Token) > 4096 || !bearer.MatchString(output.Token) || (writerProfile != "" && !providerID.MatchString(output.Account)) {
			return ephemeralGoogleGrant{}, ErrScope
		}
		grant := ephemeralGoogleGrant{token: output.Token, expires: now.Add(time.Duration(output.Seconds) * time.Second)}
		if writerProfile != "" {
			// The synthetic service account belongs to this proof-bound grant. A
			// rotated bearer keeps the binding, an independent writer never does.
			data := strings.Join([]string{"happy-owned-115-pair-preset-v1", writerProfile, writerFingerprint, folder, output.Account}, "\x00")
			hash := sha256.Sum256([]byte(data))
			grant.owned115PairBinding = hex.EncodeToString(hash[:])
		}
		return grant, nil
	}
	return &Reference115{base, journal}, nil
}

func (r *reference115Read) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true}
}
func (r *reference115Read) meta(ctx context.Context, path string, q url.Values, out any) error {
	if ctx.Err() != nil {
		return ErrScope
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, r.api+"/owned-reference/115/"+path+"?"+q.Encode(), nil)
	if e != nil {
		return ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "application/json")
	res, e := r.http.Do(req)
	if e != nil {
		return Err115Unavailable
	}
	switch res.StatusCode {
	case http.StatusUnauthorized:
		res.Body.Close()
		return Err115Expired
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		res.Body.Close()
		return Err115Unavailable
	default:
		return readJSON(res, out)
	}
}
func (r *reference115Read) roster(ctx context.Context) ([]reference115Row, error) {
	rows := []reference115Row{}
	found := map[string]bool{}
	total := -1
	for range maxCatalogPages {
		var page struct {
			Folder string             `json:"folder"`
			Offset *int               `json:"offset"`
			Total  *int               `json:"total"`
			Rows   *[]reference115Row `json:"entries"`
		}
		q := url.Values{"folder": {r.folder}, "offset": {strconv.Itoa(len(rows))}}
		if e := r.meta(ctx, "list", q, &page); e != nil {
			return nil, e
		}
		if page.Folder != r.folder || page.Offset == nil || *page.Offset != len(rows) ||
			page.Total == nil || *page.Total < 0 || *page.Total > maxCatalogPages*maxPageItems ||
			page.Rows == nil || len(*page.Rows) > maxPageItems || (total >= 0 && total != *page.Total) {
			return nil, ErrIncomplete
		}
		total = *page.Total
		if len(rows)+len(*page.Rows) > total || (len(*page.Rows) == 0 && len(rows) != total) {
			return nil, ErrIncomplete
		}
		for _, row := range *page.Rows {
			if !row.valid(r.folder) || found[row.ID] {
				return nil, ErrIncomplete
			}
			found[row.ID] = true
			rows = append(rows, row)
		}
		if len(rows) == total && ctx.Err() == nil {
			return rows, nil
		}
	}
	return nil, ErrIncomplete
}
func (r *reference115Read) List(ctx context.Context) (Catalog, error) {
	rows, e := r.roster(ctx)
	if e != nil {
		return Catalog{}, e
	}
	out := Catalog{Coverage: AuthorizedSubset, Entries: make([]Entry, 0, len(rows))}
	for _, row := range rows {
		out.Entries = append(out.Entries, row.entry())
	}
	return out, nil
}
func (r *reference115Read) Download(ctx context.Context, id string) (Download, error) {
	if !providerID.MatchString(id) {
		return Download{}, ErrInvalid
	}
	rows, e := r.roster(ctx)
	if e != nil {
		return Download{}, e
	}
	var want reference115Row
	for _, row := range rows {
		if row.ID == id {
			want = row
			break
		}
	}
	if want.Kind != KindBinary || want.Bytes > maxBinary {
		return Download{}, ErrScope
	}
	q := url.Values{"folder": {r.folder}, "id": {id}, "revision": {want.Revision}}
	var ticket struct {
		File reference115Row `json:"file"`
		URL  string          `json:"url"`
	}
	if e = r.meta(ctx, "address", q, &ticket); e != nil {
		return Download{}, e
	}
	if ticket.File != want {
		return Download{}, ErrScope
	}
	u, e := url.Parse(ticket.URL)
	if e != nil || u.Scheme != "https" || u.Scheme+"://"+u.Host != r.bytes || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || u.EscapedPath() != "/owned115/"+id || u.ForceQuery {
		return Download{}, ErrScope
	}
	params, e := url.ParseQuery(u.RawQuery)
	if e != nil || len(params) != 1 || len(params["ticket"]) != 1 || !providerID.MatchString(params.Get("ticket")) {
		return Download{}, ErrScope
	}
	var fresh reference115Row
	if e = r.meta(ctx, "file", q, &fresh); e != nil {
		return Download{}, e
	}
	if fresh != want || ctx.Err() != nil {
		return Download{}, ErrScope
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return Download{}, ErrProvider
	}
	req.Header.Set("Accept-Encoding", "identity")
	res, e := r.http.Do(req)
	if e != nil {
		return Download{}, ErrProvider
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || (res.ContentLength >= 0 && res.ContentLength != want.Bytes) ||
		(res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity") {
		return Download{}, ErrIncomplete
	}
	body, e := bounded(res.Body, want.Bytes)
	digest := sha256.Sum256(body)
	if e != nil || int64(len(body)) != want.Bytes || hex.EncodeToString(digest[:]) != want.SHA256 || ctx.Err() != nil {
		clear(body)
		return Download{}, ErrIncomplete
	}
	return Download{Entry: want.entry(), Data: body, SHA256: want.SHA256}, nil
}

func (c *Reference115) ownedCall(ctx context.Context, owner string, action func(context.Context, BinaryReader) error) error {
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(owner) || l.reader == nil {
		c.mu.Unlock()
		return ErrScope
	}
	reader, expires := l.reader, l.expires
	c.mu.Unlock()
	bounded, expiry := context.WithDeadline(ctx, expires)
	defer expiry()
	call, finish := browserOperation(bounded, l.ctx)
	defer finish()
	if call.Err() != nil {
		return ErrScope
	}
	e := action(call, reader)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l {
		return ErrScope
	}
	if errors.Is(e, Err115Expired) {
		c.clear()
		return e
	}
	if !c.clock().Before(l.expires) {
		c.clear()
		return Err115Expired
	}
	if call.Err() != nil {
		return ErrScope
	}
	return e
}
func (c *Reference115) List(ctx context.Context, owner string) (out Catalog, err error) {
	err = c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		var e error
		out, e = r.List(call)
		return e
	})
	if err != nil {
		return Catalog{}, err
	}
	return
}
func (c *Reference115) Download(ctx context.Context, owner, id string) (out Download, err error) {
	err = c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		var e error
		out, e = r.Download(call, id)
		return e
	})
	if err != nil {
		clear(out.Data)
		return Download{}, err
	}
	return
}

// With115ReferenceImportSource keeps local enrolled-file insertion inside
// the same timed read lease. The browser's selected identity is not trusted.
func (c *Reference115) With115ReferenceImportSource(ctx context.Context, owner string, selected Entry, save func(context.Context, Download) error) error {
	if save == nil || selected.Kind != KindBinary || selected.Bytes < 0 || selected.Bytes > maxBinary {
		return ErrInvalid
	}
	return c.ownedCall(ctx, owner, func(call context.Context, reader BinaryReader) error {
		file, e := reader.Download(call, selected.ID)
		defer clear(file.Data)
		if e != nil {
			return e
		}
		if file.Entry != selected || call.Err() != nil {
			return ErrScope
		}
		return save(call, file)
	})
}
