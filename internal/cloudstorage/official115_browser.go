package cloudstorage

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const Official115Provider = "115-open"
const official115Authorize = "https://passportapi.115.com/open/authorize"
const official115CodeToToken = "https://passportapi.115.com/open/authCodeToToken"

// NewOfficial115Browser is distinct from the Happy-owned fixture contract.
// The fixed folder is enforced by Happy; it is not an upstream OAuth scope.
func NewOfficial115Browser(id, secret, folder, callback, origin string, tr ...http.RoundTripper) (*BrowserConnection, error) {
	cb, err := url.Parse(callback)
	if err != nil || cb.Scheme != "https" || cb.Hostname() == "" || cb.User != nil || cb.Opaque != "" || cb.RawPath != "" || cb.RawQuery != "" || cb.ForceQuery || cb.Fragment != "" ||
		cb.Path != "/api/cloud-storage/"+Official115Provider+"/oauth/callback" || !providerID.MatchString(id) || secret == "" || !safeName(secret) {
		return nil, ErrInvalid
	}
	c, meta, err := newOfficial115Read(folder, origin, tr)
	if err != nil {
		return nil, err
	}
	c.open = func(owner string, now time.Time) (string, *regionalConsent, error) {
		state, _, pending, e := newRegionalConsent(Official115Provider, owner, now, false)
		if e != nil {
			return "", nil, e
		}
		q := url.Values{"client_id": {id}, "redirect_uri": {callback}, "response_type": {"code"}, "state": {state}}
		return official115Authorize + "?" + q.Encode(), pending, nil
	}
	c.exchange = func(ctx context.Context, pending *regionalConsent, owner, state, code string, now time.Time) (ephemeralGoogleGrant, error) {
		if len(code) > 2048 || !bearer.MatchString(code) {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		if _, ok := pending.consume(Official115Provider, owner, state, now); !ok {
			return ephemeralGoogleGrant{}, ErrScope
		}
		form := url.Values{"client_id": {id}, "client_secret": {secret}, "redirect_uri": {callback}, "code": {code}, "grant_type": {"authorization_code"}}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, official115CodeToToken, strings.NewReader(form.Encode()))
		if e != nil {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept-Encoding", "identity")
		resp, e := meta.Do(req)
		if e != nil {
			return ephemeralGoogleGrant{}, ErrProvider
		}
		return official115ReadGrant(ctx, resp, now)
	}
	return c, nil
}

func official115ReadGrant(ctx context.Context, resp *http.Response, now time.Time) (ephemeralGoogleGrant, error) {
	// Refresh tokens are deliberately neither retained nor used.
	var out struct {
		State *int `json:"state"`
		Code  *int `json:"code"`
		Data  struct {
			Access  string `json:"access_token"`
			Expires int64  `json:"expires_in"`
		} `json:"data"`
	}
	if readJSON(resp, &out) != nil || out.State == nil || *out.State != 1 || out.Code == nil || *out.Code != 0 ||
		len(out.Data.Access) > 4096 || !bearer.MatchString(out.Data.Access) || out.Data.Expires < 1 || ctx.Err() != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	return ephemeralGoogleGrant{token: out.Data.Access, expires: now.Add(time.Duration(min(out.Data.Expires, 1800)) * time.Second)}, nil
}

func newOfficial115Read(folder, origin string, tr []http.RoundTripper) (*BrowserConnection, *http.Client, error) {
	if !official115ID.MatchString(folder) || len(tr) > 1 {
		return nil, nil, ErrInvalid
	}
	downloadOrigin, err := validOfficial115DownloadOrigin(origin)
	if err != nil {
		return nil, nil, err
	}
	var audited http.RoundTripper
	if len(tr) == 1 {
		audited = tr[0]
	}
	body := newPinnedPublicBodyHTTP(downloadOrigin, audited)
	c := &BrowserConnection{provider: Official115Provider, folder: folder, clock: time.Now}
	c.reader = func(token string) (BinaryReader, error) {
		r, e := newOfficial115Catalog(token, folder, audited)
		if e != nil {
			return nil, e
		}
		r.contentOrigin, r.content = downloadOrigin, body
		return r, nil
	}
	return c, providerHTTP(audited), nil
}

// DownloadOfficial115Selection requires the actual version shown to the owner.
// Never retry a stale selection using the ID-only contract.
func (c *BrowserConnection) DownloadOfficial115Selection(ctx context.Context, owner string, selected Entry) (Download, error) {
	if c.provider != Official115Provider || selected.Kind != KindBinary || selected.Version == "" || !safeName(selected.Name) || !official115ID.MatchString(selected.ID) || selected.ID == "0" || selected.Bytes < 0 || selected.Bytes > maxBinary || selected.DocumentExport != "" {
		return Download{}, ErrInvalid
	}
	return c.downloadOfficial115Row(ctx, owner, selected.ID, &selected)
}

func (c *BrowserConnection) downloadOfficial115Row(ctx context.Context, owner, id string, reviewed *Entry) (Download, error) {
	var out Download
	err := c.run(ctx, owner, func(call context.Context, r BinaryReader) error {
		catalog, ok := r.(*official115Catalog)
		if !ok {
			return ErrScope
		}
		listed, e := catalog.List(call)
		if e != nil {
			return e
		}
		for _, row := range listed.Entries {
			if row.ID != id || row.Kind != KindBinary {
				continue
			}
			if reviewed != nil && row != *reviewed {
				return ErrIncomplete
			}
			out, e = catalog.download(call, id, &row)
			if e != nil {
				return e
			}
			if out.Entry != row {
				return ErrIncomplete
			}
			return nil
		}
		return ErrScope
	})
	if err != nil {
		clear(out.Data)
		return Download{}, err
	}
	return out, nil
}

func (c *BrowserConnection) WithOfficial115ImportSource(ctx context.Context, owner string, selected Entry, save func(context.Context, Download) error) error {
	if c.provider != Official115Provider || selected.Kind != KindBinary || selected.Version == "" || save == nil {
		return ErrScope
	}
	return c.run(ctx, owner, func(call context.Context, r BinaryReader) error {
		catalog, ok := r.(*official115Catalog)
		if !ok {
			return ErrScope
		}
		f, err := catalog.download(call, selected.ID, &selected)
		defer clear(f.Data)
		if err != nil {
			return err
		}
		if !official115ReadAllowed(call) || f.Entry != selected {
			return ErrIncomplete
		}
		return save(call, f)
	})
}
