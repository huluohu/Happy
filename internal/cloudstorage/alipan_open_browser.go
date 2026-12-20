package cloudstorage

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const OfficialAlipanProvider = "alipan-open"
const officialAlipanOrigin = "https://openapi.alipan.com"
const officialAlipanReadScope = "user:base,file:all:read"

// NewOfficialAlipanBrowser only supports an approved self-hosted read app.
// The OAuth scopes are account-wide; Happy enforces the configured account,
// drive and directory independently, and never refreshes the in-memory grant.
func NewOfficialAlipanBrowser(id, secret, account, drive, folder, callback, origin string, audit ...http.RoundTripper) (*BrowserConnection, error) {
	cb, err := url.Parse(callback)
	if err != nil || !isFixedHTTPSPath(cb, "/api/cloud-storage/"+OfficialAlipanProvider+"/oauth/callback") ||
		cb.Hostname() == "" || !safeName(secret) {
		return nil, ErrInvalid
	}
	c, meta, mk, err := officialAlipanReadSource(id, account, drive, folder, origin, audit)
	if err != nil {
		return nil, err
	}
	now := c.clock
	c.open = func(owner string, stamp time.Time) (string, *regionalConsent, error) {
		state, challenge, proof, err := newRegionalConsent(OfficialAlipanProvider, owner, stamp, true)
		if err != nil {
			return "", nil, err
		}
		q := url.Values{"client_id": {id}, "redirect_uri": {callback}, "scope": {officialAlipanReadScope},
			"response_type": {"code"}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
		return officialAlipanOrigin + "/oauth/authorize?" + q.Encode(), proof, nil
	}
	c.exchange = func(ctx context.Context, proof *regionalConsent, owner, state, code string, stamp time.Time) (ephemeralGoogleGrant, error) {
		if proof == nil || len(code) > 2048 || !bearer.MatchString(code) {
			return ephemeralGoogleGrant{}, ErrScope
		}
		verifier, ok := proof.consume(OfficialAlipanProvider, owner, state, stamp)
		if !ok || verifier == "" {
			return ephemeralGoogleGrant{}, ErrScope
		}
		ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		payload, err := json.Marshal(map[string]string{"client_id": id, "client_secret": secret, "grant_type": "authorization_code", "code": code, "code_verifier": verifier})
		if err != nil {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		defer clear(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, officialAlipanOrigin+"/oauth/access_token", bytes.NewReader(payload))
		if err != nil {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := meta.Do(req)
		if err != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		var grant struct {
			Type    string `json:"token_type"`
			Access  string `json:"access_token"`
			Seconds int64  `json:"expires_in"`
		}
		if readJSON(resp, &grant) != nil || grant.Type != "Bearer" || len(grant.Access) > 16384 || !bearer.MatchString(grant.Access) || grant.Seconds < 1 {
			return ephemeralGoogleGrant{}, ErrScope
		}
		expires := stamp.Add(time.Duration(min(grant.Seconds, 1800)) * time.Second)
		if mk(grant.Access).checkGrant(ctx) != nil || ctx.Err() != nil || !now().Before(expires) {
			return ephemeralGoogleGrant{}, ErrScope
		}
		return ephemeralGoogleGrant{token: grant.Access, expires: expires}, nil
	}
	return c, nil
}

// NewOfficialAlipanQRBrowser is the OpenAPI PKCE QR flow for a separately
// approved app. It has no client secret, inbound callback or write scope.
func NewOfficialAlipanQRBrowser(id, account, drive, folder, origin string, audit ...http.RoundTripper) (*BrowserConnection, error) {
	c, meta, _, err := officialAlipanReadSource(id, account, drive, folder, origin, audit)
	if err != nil {
		return nil, err
	}
	c.alipanQR = &alipanQRContract{api: officialAlipanOrigin, client: id, http: meta, clock: c.clock, official: true, expectedUser: account}
	return c, nil
}

func officialAlipanReadSource(id, account, drive, folder, origin string, audit []http.RoundTripper) (*BrowserConnection, *http.Client, func(string) *alipanReadContract, error) {
	if !providerID.MatchString(id) || !providerID.MatchString(account) || !providerID.MatchString(drive) ||
		!providerID.MatchString(folder) || strings.EqualFold(folder, "root") || len(audit) > 1 {
		return nil, nil, nil, ErrInvalid
	}
	content, err := validPinnedDownloadOrigin(origin, officialAlipanOrigin, "https://www.alipan.com", "https://www.aliyundrive.com")
	if err != nil {
		return nil, nil, nil, err
	}
	var tr http.RoundTripper
	if len(audit) == 1 {
		tr = audit[0]
	}
	meta, body := providerHTTP(tr), newPinnedPublicBodyHTTP(content, tr)
	now := time.Now
	mk := func(token string) *alipanReadContract {
		return &alipanReadContract{api: officialAlipanOrigin, content: content, token: token, drive: drive, folder: folder,
			clock: now, http: meta, pinnedBody: body, expectedAccount: account}
	}
	c := &BrowserConnection{provider: OfficialAlipanProvider, folder: folder, clock: now}
	c.reader = func(token string) (BinaryReader, error) { return mk(token), nil }
	return c, meta, mk, nil
}

type officialAlipanReadGuardKey struct{}

func officialAlipanReadAllowed(ctx context.Context) bool {
	guard, _ := ctx.Value(officialAlipanReadGuardKey{}).(func() bool)
	return ctx.Err() == nil && (guard == nil || guard())
}

// Bind every request to the captured local read lease, not just the final
// bytes or catalog. The timer still retires idle leases, but it is not an
// authorization check between requests and may run after the clock expires.
func (c *BrowserConnection) runOfficialAlipanReader(caller, parent context.Context, lease *browserLease, reader BinaryReader, use func(context.Context, BinaryReader) error) error {
	if err := caller.Err(); err != nil {
		return err
	}
	deadline := lease.expires // Immutable after this reader is admitted.
	bounded, cancel := context.WithTimeout(parent, deadline.Sub(c.clock()))
	defer cancel()
	read := context.WithValue(bounded, officialAlipanReadGuardKey{}, func() bool {
		return officialAlipanReadAllowed(parent) && lease.ctx.Err() == nil && c.clock().Before(deadline)
	})
	var err error
	if officialAlipanReadAllowed(read) {
		err = use(read, reader)
	}
	if callerErr := caller.Err(); callerErr != nil {
		return callerErr
	}
	if !officialAlipanReadAllowed(caller) {
		if err := caller.Err(); err != nil {
			return err
		}
		return ErrScope
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if callerErr := caller.Err(); callerErr != nil {
		return callerErr
	}
	if c.lease != lease {
		return ErrScope
	}
	if !c.clock().Before(deadline) {
		c.clear()
		return ErrScope
	}
	if read.Err() != nil {
		return ErrScope
	}
	return err
}

func (c *BrowserConnection) DownloadOfficialAlipanSelection(ctx context.Context, owner string, selected Entry) (Download, error) {
	return c.readOfficialAlipanSelection(ctx, owner, selected, nil, nil)
}

func (c *BrowserConnection) WithOfficialAlipanImportSource(ctx context.Context, owner string, selected Entry, save func(context.Context, Download) error) error {
	if save == nil {
		return ErrScope
	}
	_, err := c.readOfficialAlipanSelection(ctx, owner, selected, nil, save)
	return err
}

func (c *BrowserConnection) readOfficialAlipanSelection(ctx context.Context, owner string, selected Entry, pin *ReviewedAlipanImport, save func(context.Context, Download) error) (Download, error) {
	const prefix = "ali-v1."
	if c.provider != OfficialAlipanProvider || selected.Kind != KindBinary || !providerID.MatchString(selected.ID) || selected.ID == "root" || !safeName(selected.Name) ||
		selected.Bytes < 0 || selected.Bytes > maxBinary || selected.DocumentExport != "" || !strings.HasPrefix(selected.Version, prefix) || len(selected.Version) != len(prefix)+64 {
		return Download{}, ErrScope
	}
	if _, err := hex.DecodeString(selected.Version[len(prefix):]); err != nil {
		return Download{}, ErrScope
	}
	var out Download
	err := c.run(ctx, owner, func(call context.Context, r BinaryReader) error {
		reader, ok := r.(*alipanReadContract)
		if !ok || reader.pinnedBody == nil {
			return ErrScope
		}
		var original *browserLease
		if save != nil || pin != nil {
			c.mu.Lock()
			original = c.lease
			if pin != nil && (!pin.currentLocked() || original.reader != reader) {
				c.mu.Unlock()
				return ErrAlipanReviewChanged
			}
			ok := original.owned(owner) && original.reader == reader && original.ctx.Err() == nil && c.clock().Before(original.expires)
			c.mu.Unlock()
			if !ok {
				return ErrScope
			}
		}
		current, err := reader.List(call)
		if err != nil {
			return err
		}
		if current.Coverage != AuthorizedSubset || !slices.Contains(current.Entries, selected) {
			return ErrScope
		}
		out, err = reader.downloadChecked(call, selected.ID, nil, &selected)
		if err != nil {
			return err
		}
		if call.Err() != nil || out.Entry != selected {
			return ErrIncomplete
		}
		if save != nil {
			// Admit this local save against the exact original lease, even
			// if expiry or disconnect has not yet reached the call context.
			// Never hold the lock across local I/O. A later revocation can
			// still make the result uncertain; run checks again on return.
			c.mu.Lock()
			admit := c.lease == original && original.owned(owner) && original.reader == reader &&
				original.ctx.Err() == nil && call.Err() == nil && c.clock().Before(original.expires)
			c.mu.Unlock()
			if !admit {
				return ErrScope
			}
			return save(call, out)
		}
		return nil
	})
	if err != nil || save != nil {
		clear(out.Data)
		return Download{}, err
	}
	return out, nil
}

// AlipanImportReview describes the original connected view, not permission.
type AlipanImportReview struct {
	Folder   string `json:"folder"`
	Revision string `json:"revision"`
}

var ErrAlipanReviewChanged = errors.New("alipan import review changed")

type ReviewedAlipanImport struct {
	c      *BrowserConnection
	lease  *browserLease
	owner  string
	review AlipanImportReview
}

func (r *ReviewedAlipanImport) currentLocked() bool {
	c, l := r.c, r.lease
	return c.provider == OfficialAlipanProvider && r.owner != "" && c.lease == l && l.owned(r.owner) &&
		l.reader != nil && l.ctx.Err() == nil && c.clock().Before(l.expires) &&
		r.review.Folder != "" && r.review.Folder == c.folder && len(r.review.Revision) == 64 &&
		subtle.ConstantTimeCompare([]byte(l.officialAlipanReadRevision), []byte(r.review.Revision)) == 1
}
func (c *BrowserConnection) BindAlipanImport(owner string, review AlipanImportReview) (*ReviewedAlipanImport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	r := &ReviewedAlipanImport{c, c.lease, owner, review}
	if !r.currentLocked() {
		return nil, ErrAlipanReviewChanged
	}
	return r, nil
}

// List binds the approved one-level roster to the exact reader selected by
// the page, including when another tab reauthorizes before dispatch.
func (r *ReviewedAlipanImport) List(ctx context.Context) (Catalog, error) {
	if r == nil || r.c == nil {
		return Catalog{}, ErrInvalid
	}
	var out Catalog
	err := r.c.run(ctx, r.owner, func(call context.Context, reader BinaryReader) error {
		r.c.mu.Lock()
		same := r.currentLocked() && r.lease.reader == reader
		r.c.mu.Unlock()
		if !same {
			return ErrAlipanReviewChanged
		}
		var e error
		out, e = reader.List(call)
		return e
	})
	if err != nil {
		return Catalog{}, err
	}
	return out, nil
}

// Download uses the same reviewed owner, directory and exact ephemeral reader
// as a local copy. No local publication or additional provider scope is used.
func (r *ReviewedAlipanImport) Download(ctx context.Context, selected Entry) (Download, error) {
	if r == nil || r.c == nil {
		return Download{}, ErrInvalid
	}
	return r.c.readOfficialAlipanSelection(ctx, r.owner, selected, r, nil)
}

// Active rechecks the original lease before the server emits an attachment.
func (r *ReviewedAlipanImport) Active() bool {
	if r == nil || r.c == nil {
		return false
	}
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	return r.currentLocked()
}

// Read pins the original lease before contacting the provider and serializes
// only terminal publication with disconnect. The caller stages outside the lock.
func (r *ReviewedAlipanImport) Read(ctx context.Context, selected Entry, use func(context.Context, Download, BaiduImportPublish) error) error {
	if r == nil || r.c == nil || use == nil {
		return ErrInvalid
	}
	_, err := r.c.readOfficialAlipanSelection(ctx, r.owner, selected, r, func(call context.Context, file Download) error {
		active := true
		defer func() { r.c.mu.Lock(); active = false; r.c.mu.Unlock() }()
		return use(call, file, func(commit func() error) error {
			r.c.mu.Lock()
			defer r.c.mu.Unlock()
			if !active || commit == nil || call.Err() != nil || !r.currentLocked() {
				return ErrAlipanReviewChanged
			}
			active = false
			return commit()
		})
	})
	return err
}

// DisconnectOfficialAlipanReviewed retires only the reader the user saw.
// A pending OAuth challenge is not a reader and is never canceled here.
func (c *BrowserConnection) DisconnectOfficialAlipanReviewed(owner string, review AlipanImportReview) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := ReviewedAlipanImport{c, c.lease, owner, review}
	if !r.currentLocked() {
		return false
	}
	c.clear()
	return true
}
