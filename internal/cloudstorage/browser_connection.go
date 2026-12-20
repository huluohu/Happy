package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type BrowserStart struct {
	Handle string `json:"handle,omitempty"`
	URL    string `json:"url,omitempty"`
	QRPNG  string `json:"qrPng,omitempty"`
	Folder string `json:"folder"`

	// Local cancellation identity, kept out of this public response.
	BaiduDirectoryReview string `json:"-"`
}

type BrowserStatus struct {
	// This opaque selector is not a credential. It identifies only one
	// already connected Baidu lease in this management session.
	BaiduDisconnectRevision string `json:"baiduDisconnectRevision,omitempty"`

	// Opaque selector only; an authenticated owner and the same live
	// connection are still required to start a local scheduled import.
	Official115ReadRevision string `json:"official115ReadRevision,omitempty"`
	// Selector for an owner-reviewed local copy, never an OAuth credential.
	OfficialAlipanReadRevision string `json:"officialAlipanReadRevision,omitempty"`

	Official115Device   bool     `json:"official115Device,omitempty"`
	OfficialAlipanQR    bool     `json:"officialAlipanQR,omitempty"`
	QuarkOwnedWrite     bool     `json:"quarkOwnedWrite,omitempty"`
	AlipanQR            bool     `json:"alipanQR,omitempty"`
	AlipanGrantMillis   int64    `json:"alipanGrantMillis,omitempty"`
	AlipanRecovery      bool     `json:"alipanRecovery,omitempty"`
	AlipanWrite         bool     `json:"alipanWrite,omitempty"`
	AlipanQROrigin      string   `json:"alipanQROrigin,omitempty"`
	Reference115Write   bool     `json:"reference115Write,omitempty"`
	ReferenceOrigin     string   `json:"referenceOrigin,omitempty"`
	Available           bool     `json:"available"`
	Connected           bool     `json:"connected"`
	Authorized          bool     `json:"authorized,omitempty"`
	BaiduUpload         bool     `json:"baiduUpload,omitempty"`
	BaiduScheduleUpload bool     `json:"baiduScheduleUpload,omitempty"`
	BaiduAddOnly        bool     `json:"baiduAddOnly,omitempty"`
	WriteAvailable      bool     `json:"writeAvailable,omitempty"`
	WriteAuthorized     bool     `json:"writeAuthorized,omitempty"`
	Picker              bool     `json:"picker,omitempty"`
	Folder              string   `json:"folder,omitempty"`
	Directory           bool     `json:"directory,omitempty"`
	Awaiting            bool     `json:"awaiting,omitempty"`
	Ready               bool     `json:"ready,omitempty"`
	BaiduPendingURL     string   `json:"baiduPendingUrl,omitempty"`
	BaiduReviewID       string   `json:"baiduDirectoryReview,omitempty"`
	BaiduGrantID        string   `json:"baiduDirectoryGrant,omitempty"`
	GoogleUpload        bool     `json:"googleUpload,omitempty"`
	GoogleImport        bool     `json:"googleImport,omitempty"`
	GoogleImportIDs     []string `json:"googleImportIds,omitempty"`

	BaiduDirectoryCallback string `json:"baiduDirectoryCallback,omitempty"`
}

type BrowserConnection struct {
	provider, folder  string
	referenceOrigin   string
	clock             func() time.Time
	open              func(string, time.Time) (string, *regionalConsent, error)
	exchange          func(context.Context, *regionalConsent, string, string, string, time.Time) (ephemeralGoogleGrant, error)
	reader            func(string) (BinaryReader, error)
	openDirectory     func(context.Context, string) (*baiduDirectorySession, error)
	alipanQR          *alipanQRContract
	official115Device *official115DeviceContract
	alipanWrite       *alipanOwnedWriteConfig
	alipanRecovery    *alipanRecoveryConfig
	picker            *googlePickerConfig
	dropbox           *dropboxBrowserFill
	baiduUpload       *baiduBrowserUpload
	baiduModeBinding  string
	baiduModeCustody  func() bool
	baiduTimedPaused  atomic.Bool
	googleCreate      *googleBrowserCreate
	mu                sync.Mutex
	lease             *browserLease
	archiveBusy       atomic.Bool

	// Protected by mu; a fresh startup loads the verified mode independently.
	baiduModeChangeUnconfirmed bool
	official115DeviceRetired   bool
	officialAlipanQRRetired    bool

	baiduDirectoryApp      string
	baiduDirectoryCallback string
}

type browserLease struct {
	baiduDisconnectRevision    string
	official115ReadRevision    string
	officialAlipanReadRevision string

	owned115PairBinding    string
	owner                  string
	alipanPending          *alipanQRPending
	official115Pending     *official115DevicePending
	official115Polling     bool
	official115Next        time.Time
	official115Scanned     bool
	alipanFolderView       map[string]alipanFolderTarget
	alipanPolling          bool
	alipanReview           *alipanUploadReview
	alipanPairReview       *baiduPairReview
	directoryPending       *baiduDirectorySession
	directoryBusy          bool
	baiduDirectoryGrant    string
	baiduScheduledAccount  atomic.Pointer[string]
	pending                *regionalConsent
	expires                time.Time
	ctx                    context.Context
	cancel                 context.CancelFunc
	reader                 BinaryReader
	grant                  string
	folder                 string
	selection              *googlePickerSelection
	dropRead, dropWrite    dropboxAccountGrant
	dropPending            *regionalConsent
	dropReview             *dropboxFillDraft
	baiduUploadReview      *baiduUploadReview
	baiduDeviceBatchReview *baiduDeviceBatchReview
	baiduImportBatch       *baiduBatchApproval
	baiduFillReview        *baiduFillReview
	reference115PairReview *reference115PairReview
	reference115Review     *reference115Review
	baiduPairReview        *baiduPairReview
	dropboxImportReview    *dropboxImportReview
	dropBusy               bool
	googleImportTicket     string
	googleImportIDs        map[string]bool
	googleImportReview     *googleImportReview
	googleCreateReview     *googleCreateReview
}

func (*BrowserConnection) String() string     { return "[storage browser connection redacted]" }
func (c *BrowserConnection) GoString() string { return c.String() }

func (l *browserLease) owned(owner string) bool {
	return l != nil && subtle.ConstantTimeCompare([]byte(l.owner), []byte(owner)) == 1
}

func (c *BrowserConnection) prune(now time.Time) {
	if l := c.lease; l != nil && l.directoryPending != nil && !l.directoryBusy && l.directoryPending.declined.Load() {
		// The directory-only lease has no reader or other grant. Its listener
		// is already retired; let its handler flush the denial page before
		// canceling the old lease's parent. A new Begin binds independently.
		c.lease = nil
		context.AfterFunc(l.directoryPending.ctx, l.cancel)
		return
	}
	if l := c.lease; l != nil && (!now.Before(l.expires) || (l.directoryPending != nil && !l.directoryBusy && l.directoryPending.ctx.Err() != nil)) {
		c.clear()
		return
	}
	if l := c.lease; l != nil && l.dropReview != nil && !now.Before(l.dropReview.expires) {
		l.dropReview.erase()
		l.dropReview = nil
	}
}
func (c *BrowserConnection) clear() {
	if l := c.lease; l != nil {
		if l.alipanPending != nil {
			l.alipanPending.erase()
		}
		if l.pending != nil {
			l.pending.cancel()
		}
		if l.directoryPending != nil {
			l.directoryPending.close()
		}
		if l.dropPending != nil {
			l.dropPending.cancel()
		}
		l.dropReview.erase()
		l.dropReview = nil
		l.dropRead, l.dropWrite = dropboxAccountGrant{}, dropboxAccountGrant{}
		l.selection = nil
		l.googleImportTicket = ""
		l.googleImportIDs = nil
		l.googleImportReview = nil
		l.official115Pending = nil
		l.grant = ""
		l.cancel()
		c.lease = nil
	}
}
func (c *BrowserConnection) Begin(owner string) (BrowserStart, error) {
	if c.alipanQR != nil || c.official115Device != nil {
		return BrowserStart{}, ErrScope
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	// Official Alipan and 115 callbacks have no refresh-by-Begin. While a challenge, its
	// exchange or a reader is live even the same owner must not replace it.
	if c.lease != nil && (c.provider == OfficialAlipanProvider || c.provider == Official115Provider || !c.lease.owned(owner)) {
		return BrowserStart{}, ErrScope
	}
	if c.openDirectory != nil {
		// Do not replace a binding that may currently own the registered port.
		if c.lease != nil {
			return BrowserStart{}, ErrScope
		}
		ctx, cancel := context.WithCancel(context.Background())
		session, e := c.openDirectory(ctx, owner)
		if e != nil {
			cancel()
			return BrowserStart{}, e
		}
		c.lease = &browserLease{owner: owner, directoryPending: session, expires: now.Add(5 * time.Minute), ctx: ctx, cancel: cancel}
		return BrowserStart{URL: session.authorizeURL, Folder: c.folder, BaiduDirectoryReview: session.reviewID}, nil
	}
	u, h, e := c.open(owner, now)
	if e != nil {
		return BrowserStart{}, e
	}
	c.clear()
	ctx, cancel := context.WithCancel(context.Background())
	c.lease = &browserLease{owner: owner, pending: h, expires: now.Add(5 * time.Minute), ctx: ctx, cancel: cancel}
	return BrowserStart{URL: u, Folder: c.folder}, nil
}
func (c *BrowserConnection) baiduUploadReady() bool {
	return c.baiduUpload != nil && (c.baiduUpload.currentData == nil || c.baiduUpload.currentData()) && c.baiduUpload.fence.bound()
}

func (c *BrowserConnection) baiduBatchWritable() bool {
	return c.baiduUploadReady() && !c.baiduUpload.manualOnly && !c.baiduTimedPaused.Load()
}

func (c *BrowserConnection) Status(owner string) BrowserStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	s := BrowserStatus{Available: true, Official115Device: c.official115Device != nil, ReferenceOrigin: c.referenceOrigin, Picker: c.picker != nil, Directory: c.openDirectory != nil, WriteAvailable: c.dropbox != nil, BaiduScheduleUpload: c.baiduBatchWritable(), Folder: c.folder}
	if owner != "" {
		s.BaiduDirectoryCallback = c.baiduDirectoryCallback
	}
	if c.alipanQR != nil {
		if c.alipanQR.official {
			s.OfficialAlipanQR = true
		} else {
			s.AlipanQR, s.AlipanQROrigin, s.AlipanWrite = true, c.alipanQR.qrOrigin, c.alipanWriteCurrent()
			s.AlipanRecovery = c.alipanRecovery != nil
		}
	}
	if l := c.lease; l.owned(owner) {
		s.Authorized = l.reader != nil || l.grant != ""
		s.Connected = l.reader != nil
		if s.Connected {
			if c.provider == Official115Provider {
				s.Official115ReadRevision = l.official115ReadRevision
			}
			if c.provider == OfficialAlipanProvider && owner != "" {
				s.OfficialAlipanReadRevision = l.officialAlipanReadRevision
			}
			s.BaiduGrantID = l.baiduDirectoryGrant
			if c.provider == "baidu" && owner != "" {
				s.BaiduDisconnectRevision = l.baiduDisconnectRevision
			}
		}
		if c.alipanQR != nil && !c.alipanQR.official && s.Connected {
			s.AlipanGrantMillis = max(1, l.expires.Sub(now).Milliseconds())
		}
		s.BaiduUpload = s.Connected && c.baiduUploadReady()
		s.BaiduAddOnly = s.BaiduUpload && c.baiduUpload.currentData != nil
		s.GoogleUpload = s.Connected && c.googleCreate != nil && l.folder == c.folder
		s.GoogleImport = l.googleImportTicket != ""
		if s.GoogleImport {
			for id := range l.googleImportIDs {
				s.GoogleImportIDs = append(s.GoogleImportIDs, id)
			}
			slices.Sort(s.GoogleImportIDs)
		}
		s.Awaiting = l.directoryPending != nil || ((c.alipanQR != nil || c.official115Device != nil) && l.reader == nil)
		if (c.provider == OfficialAlipanProvider && c.alipanQR == nil) || (c.provider == Official115Provider && c.official115Device == nil) {
			s.Awaiting = l.pending != nil && l.reader == nil
		}
		s.Ready = l.directoryPending != nil && !l.directoryBusy && len(l.directoryPending.codes) == 1
		if l.directoryPending != nil {
			s.BaiduReviewID = l.directoryPending.reviewID
		}
		// Only the same tracked management session may reopen an unused
		// consent link. Do not return callback data or a consumed URL.
		if pending := l.directoryPending; pending != nil && !l.directoryBusy && pending.ctx.Err() == nil && !pending.sealed.Load() {
			s.BaiduPendingURL = pending.authorizeURL
		}
		s.WriteAuthorized = c.dropbox != nil && validDropboxWritePair(l.dropRead, l.dropWrite, c.clock())
		if l.folder != "" {
			s.Folder = l.folder
		}
	}
	return s
}
func newBaiduDisconnectRevision() string {
	var raw [32]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// DisconnectBaiduReviewed retires only the connected lease the current
// owner reviewed. A pending directory confirmation has a separate cancel path.
func (c *BrowserConnection) DisconnectBaiduReviewed(owner, revision string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lease
	if c.provider != "baidu" || owner == "" || len(revision) != 64 || !l.owned(owner) ||
		l.reader == nil || l.directoryPending != nil || l.directoryBusy ||
		l.ctx.Err() != nil || !c.clock().Before(l.expires) ||
		subtle.ConstantTimeCompare([]byte(l.baiduDisconnectRevision), []byte(revision)) != 1 {
		return false
	}
	c.clear()
	return true
}

func (c *BrowserConnection) Disconnect(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease.owned(owner) {
		c.clear()
	}
}
func browserOperation(parent, lease context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(lease, cancel)
	if lease.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}
func (c *BrowserConnection) Complete(ctx context.Context, owner, state, code string) error {
	if c.openDirectory != nil || c.alipanQR != nil || c.official115Device != nil {
		return ErrScope
	}
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.reader != nil || l.grant != "" {
		c.mu.Unlock()
		return ErrInvalid
	}
	c.mu.Unlock()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	var grant ephemeralGoogleGrant
	var dGrant dropboxAccountGrant
	var e error
	if c.dropbox != nil {
		dGrant, e = c.dropbox.read.exchangeAccount(ctx, l.pending, owner, state, code, now)
		if e == nil && !dropboxUserAccount.MatchString(dGrant.account) {
			e = ErrScope
		}
		grant = ephemeralGoogleGrant{token: dGrant.token, expires: dGrant.expires}
	} else {
		grant, e = c.exchange(ctx, l.pending, owner, state, code, now)
	}
	if e != nil {
		return e
	}
	var reader BinaryReader
	if c.picker == nil {
		reader, e = c.reader(grant.token)
		if c.provider == Official115Provider {
			// As for device approval, the callback only grants access after
			// two stable scans of the configured directory. Never hold the
			// connection lock across upstream I/O.
			deadline := grant.expires
			if l.expires.Before(deadline) {
				deadline = l.expires
			}
			probe, stop := context.WithTimeout(ctx, deadline.Sub(c.clock()))
			probe = context.WithValue(probe, official115ReadGuardKey{}, func() bool {
				return l.ctx.Err() == nil && c.clock().Before(deadline)
			})
			if e == nil {
				_, e = reader.List(probe)
			}
			if !official115ReadAllowed(probe) {
				e = ErrScope
			}
			stop()
			if e != nil {
				c.mu.Lock()
				if c.lease == l {
					c.clear()
				} else {
					e = ErrScope
				}
				c.mu.Unlock()
			}
		}
		if e != nil {
			return e
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) || !c.clock().Before(grant.expires) {
		return ErrScope
	}
	l.reader = reader
	if c.provider == Official115Provider && reader != nil {
		l.official115ReadRevision = newOfficial115ReadRevision()
	}
	if c.provider == "baidu" && reader != nil {
		l.baiduDisconnectRevision = newBaiduDisconnectRevision()
	}
	l.owned115PairBinding = grant.owned115PairBinding
	l.dropRead = dGrant
	if c.picker != nil {
		l.grant = grant.token
	}
	l.expires = now.Add(30 * time.Minute)
	if grant.expires.Before(l.expires) {
		l.expires = grant.expires
	}
	if c.provider == OfficialAlipanProvider {
		var revision [32]byte
		rand.Read(revision[:])
		l.officialAlipanReadRevision = hex.EncodeToString(revision[:])
		timer := time.AfterFunc(l.expires.Sub(c.clock()), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.lease == l {
				c.clear()
			}
		})
		cancel := l.cancel
		l.cancel = func() { timer.Stop(); cancel() }
	}
	return nil
}
func (c *BrowserConnection) run(ctx context.Context, owner string, use func(context.Context, BinaryReader) error) error {
	return c.runForBaiduGrant(ctx, owner, "", use)
}

func (c *BrowserConnection) runForBaiduGrant(ctx context.Context, owner, expectedGrant string, use func(context.Context, BinaryReader) error) error {
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if expectedGrant != "" && (!l.owned(owner) || l.reader == nil ||
		subtle.ConstantTimeCompare([]byte(l.baiduDirectoryGrant), []byte(expectedGrant)) != 1) {
		c.mu.Unlock()
		return ErrBaiduRecoveryGrant
	}
	if !l.owned(owner) || l.reader == nil {
		c.mu.Unlock()
		return ErrScope
	}
	reader := l.reader
	c.mu.Unlock()
	caller := ctx
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	if c.provider == OfficialAlipanProvider {
		return c.runOfficialAlipanReader(caller, ctx, l, reader, use)
	}
	if ctx.Err() != nil {
		return ErrScope
	}
	if c.provider == Official115Provider {
		// Manual list, download and import must honor the original lease
		// between provider calls, not just after the caller has saved a file.
		parent, deadline := ctx, l.expires
		bounded, cancel := context.WithTimeout(parent, deadline.Sub(c.clock()))
		defer cancel()
		ctx = context.WithValue(bounded, official115ReadGuardKey{}, func() bool {
			return official115ReadAllowed(parent) && l.ctx.Err() == nil && c.clock().Before(deadline)
		})
	}
	if e := use(ctx, reader); e != nil {
		if c.provider == Official115Provider {
			return c.official115ReadError(ctx, l, e)
		}
		if c.provider == "baidu" && errors.Is(e, ErrBaiduGrant) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.lease != l {
				// A late reply must not affect a newer authorization.
				return ErrScope
			}
			c.clear()
		}
		return e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) {
		return ErrScope
	}
	return nil
}
func (c *BrowserConnection) List(ctx context.Context, owner string) (Catalog, error) {
	return c.listForBaiduGrant(ctx, owner, "")
}

// ListBaiduDirectoryReviewed must not read through whichever grant happens to
// be current after the owner clicks Browse in a previously opened tab.
func (c *BrowserConnection) ListBaiduDirectoryReviewed(ctx context.Context, owner, grant string) (Catalog, error) {
	if !c.isBaiduDirectoryReview(grant) {
		return Catalog{}, ErrBaiduRecoveryGrant
	}
	return c.listForBaiduGrant(ctx, owner, grant)
}

func (c *BrowserConnection) isBaiduDirectoryReview(grant string) bool {
	return c.provider == "baidu" && c.openDirectory != nil && len(grant) == 43
}

func (c *BrowserConnection) listForBaiduGrant(ctx context.Context, owner, grant string) (Catalog, error) {
	var out Catalog
	e := c.runForBaiduGrant(ctx, owner, grant, func(ctx context.Context, r BinaryReader) error {
		var e error
		out, e = r.List(ctx)
		return e
	})
	if e != nil {
		return Catalog{}, e
	}
	return out, nil
}
func (c *BrowserConnection) Download(ctx context.Context, owner, id string) (Download, error) {
	if c.provider == OfficialAlipanProvider {
		return Download{}, ErrScope // Official personal-drive downloads require an explicit selected row.
	}
	if c.provider == "baidu" {
		return c.downloadBaiduRow(ctx, owner, id, nil)
	}
	if c.provider == Official115Provider {
		// Existing ID-only clients select from the current authorized listing.
		return c.downloadOfficial115Row(ctx, owner, id, nil)
	}
	var out Download
	e := c.run(ctx, owner, func(ctx context.Context, r BinaryReader) error {
		cat, e := r.List(ctx)
		if e != nil {
			return e
		}
		for _, item := range cat.Entries {
			if item.ID == id && item.Kind == KindBinary {
				out, e = r.Download(ctx, id)
				return e
			}
		}
		return ErrScope
	})
	if e != nil {
		clear(out.Data)
		return Download{}, e
	}
	return out, nil
}
