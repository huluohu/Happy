package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"regexp"
	"time"
)

type googlePickerConfig struct {
	appID, key string
	makeReader func(string, string) (*GooglePickerCatalog, error)
}
type googlePickerSelection struct {
	ticket  [32]byte
	created time.Time
	mode    string
}

type GooglePickerInitialization struct {
	Ticket string `json:"ticket"`
	Token  string `json:"token"`
	AppID  string `json:"appId"`
	Key    string `json:"key"`
	Folder string `json:"folder,omitempty"`
	Mode   string `json:"mode"`
}

func (GooglePickerInitialization) String() string     { return "[Google Picker initialization redacted]" }
func (p GooglePickerInitialization) GoString() string { return p.String() }

var googleProjectNumber = regexp.MustCompile(`^[0-9]{6,24}$`)

func NewGooglePickerBrowser(id, secret, callback, optionalFolder, appID, browserKey string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if !googleProjectNumber.MatchString(appID) || len(browserKey) < 16 || len(browserKey) > 120 || !providerID.MatchString(browserKey) || len(audited) > 1 {
		return nil, ErrInvalid
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	o, e := newGoogleConsent(id, secret, callback, googleToken, tr)
	if e != nil {
		return nil, e
	}
	mk := func(folder, grant string) (*GooglePickerCatalog, error) {
		return newGooglePickerCatalog(googleDriveOrigin, folder, grant, tr)
	}
	if optionalFolder != "" {
		if _, e = mk(optionalFolder, "validation"); e != nil {
			return nil, e
		}
	}
	return &BrowserConnection{provider: "google", folder: optionalFolder, clock: time.Now, open: o.begin, exchange: o.exchange, picker: &googlePickerConfig{appID, browserKey, mk}}, nil
}

// PickerTicket is for the isolated, same-origin Google Picker page only. Its
// caller must hold the exact issued local owner session; never log responses.
func (c *BrowserConnection) PickerTicket(owner, mode string) (GooglePickerInitialization, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if c.picker == nil || !l.owned(owner) || l.grant == "" || !(mode == "folder" && l.folder == "" || mode == "files" && l.folder != "") {
		return GooglePickerInitialization{}, ErrScope
	}
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return GooglePickerInitialization{}, ErrProvider
	}
	ticket := base64.RawURLEncoding.EncodeToString(b[:])
	l.selection = &googlePickerSelection{ticket: sha256.Sum256([]byte(ticket)), created: now, mode: mode}
	folder := l.folder
	if folder == "" {
		folder = c.folder
	}
	return GooglePickerInitialization{ticket, l.grant, c.picker.appID, c.picker.key, folder, mode}, nil
}

// PickerApply accepts only provider-confirmed items inside the selected scope.
// A folder selection binds the current lease once; change it by disconnecting.
func (c *BrowserConnection) PickerApply(ctx context.Context, owner, ticket string, items []string) error {
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	if len(ticket) != 43 || len(items) == 0 || len(items) > 8 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, id := range items {
		if id == "root" || seen[id] || !providerID.MatchString(id) {
			return ErrInvalid
		}
		seen[id] = true
	}
	h := sha256.Sum256([]byte(ticket))
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if c.picker == nil || !l.owned(owner) || l.selection == nil || l.grant == "" {
		c.mu.Unlock()
		return ErrScope
	}
	s := l.selection
	if now.Before(s.created) || !now.Before(s.created.Add(2*time.Minute)) || subtle.ConstantTimeCompare(h[:], s.ticket[:]) != 1 {
		c.mu.Unlock()
		return ErrScope
	}
	l.selection = nil
	grant, folder := l.grant, l.folder
	c.mu.Unlock()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	if ctx.Err() != nil {
		return ErrScope
	}
	switch s.mode {
	case "folder":
		if len(items) != 1 || c.folder != "" && c.folder != items[0] {
			return ErrScope
		}
		folder = items[0]
	case "files":
		if folder == "" {
			return ErrScope
		}
	default:
		return ErrInvalid
	}
	r, e := c.picker.makeReader(folder, grant)
	if e != nil {
		return e
	}
	root, e := r.meta(ctx, folder)
	if e != nil || root.MIME != googleFolder {
		return ErrScope
	}
	if s.mode == "files" {
		for _, id := range items {
			entry, e := r.meta(ctx, id)
			if e != nil || !r.exactParent(entry) || entry.MIME == googleFolder || entry.MIME == googleShortcut {
				return ErrScope
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) {
		return ErrScope
	}
	if s.mode == "folder" {
		if l.folder != "" {
			return ErrScope
		}
		l.folder, l.reader = folder, r
	} else {
		l.googleImportTicket = base64.RawURLEncoding.EncodeToString(h[:])
		l.googleImportIDs = seen
		l.googleImportReview = nil
	}
	return nil
}
