package onedrive

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

type UploadStatus struct {
	Available      bool   `json:"available"`
	Phase          string `json:"phase"`
	Ready          bool   `json:"ready"`
	Folder         string `json:"folder,omitempty"`
	MaximumBytes   int    `json:"maximumBytes"`
	PairAvailable  bool   `json:"pairAvailable,omitempty"`
	PairConfigured bool   `json:"pairConfigured,omitempty"`
}
type UploadStep struct {
	Phase            string `json:"phase"`
	AuthorizationURL string `json:"authorizationUrl,omitempty"`
}
type UploadReview struct {
	ID     string `json:"reviewId"`
	Folder string `json:"folder"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}
type UploadReceipt struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type uploadPending struct {
	owner, session string
	original       *currentGrant
	consent        *pairedConsent
	read           *pairedGrant
	phase          string
	code           string
	working        bool
	ctx            context.Context
	cancel         context.CancelFunc
}
type uploadConnection struct {
	owner, session, account, folder, folderName string
	base                                        *currentGrant
	uploader                                    *CreateOnlyUploader
	ctx                                         context.Context
	cancel                                      context.CancelFunc
	working                                     bool
}
type stagedUpload struct {
	public        UploadReview
	data          []byte
	forConnection *uploadConnection
	expires       time.Time
}

// UploadWorkflow is an opt-in owner workflow. It does not change the existing
// read connector or use an existing legacy read token for upload identity.
type UploadWorkflow struct {
	base                      *Connection
	readOAuth, writeOAuth     *pairedOAuth
	journalPath, uploadOrigin string
	uploadTransport           http.RoundTripper
	pairAnchor                atomic.Pointer[string]
	mu                        sync.Mutex
	pending                   *uploadPending
	active                    *uploadConnection
	review                    *stagedUpload
	fill                      *stagedFill
}

// UploadWorkflowTransports lets trusted Go hosts provide independently
// audited transports. Native startup uses fixed Microsoft endpoints and
// never accepts a transport from its management UI or on-disk profile.
type UploadWorkflowTransports struct {
	Identity http.RoundTripper
	Upload   http.RoundTripper
}

func NewPersonalUploadWorkflow(base *Connection, writeApp, writeSecret, callback, uploadOrigin, journalPath string, transports ...UploadWorkflowTransports) (*UploadWorkflow, error) {
	if base == nil || base.oauth == nil || base.oauth.clientID == writeApp || journalPath == "" || len(transports) > 1 {
		return nil, ErrUploadInvalid
	}
	var pinned UploadWorkflowTransports
	if len(transports) == 1 {
		pinned = transports[0]
	}
	read, e := newPairedOAuth(personalAuthority, microsoftConsumerKeys, base.oauth.clientID, base.oauth.clientSecret, callback, false, pinned.Identity)
	if e != nil {
		return nil, e
	}
	write, e := newPairedOAuth(personalAuthority, microsoftConsumerKeys, writeApp, writeSecret, callback, true, pinned.Identity)
	if e != nil {
		return nil, e
	}
	u, e := httpsURL(uploadOrigin)
	if e != nil || u.EscapedPath() != "" || u.RawQuery != "" || u.ForceQuery {
		return nil, ErrUploadInvalid
	}
	return &UploadWorkflow{base: base, readOAuth: read, writeOAuth: write, journalPath: journalPath, uploadOrigin: uploadOrigin, uploadTransport: pinned.Upload}, nil
}

var pairFingerprintPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// SetPairJournalAnchor pins a trust root supplied by the external private
// profile. Service startup cannot enroll or substitute this root.
func (w *UploadWorkflow) SetPairJournalAnchor(fingerprint string) error {
	if !pairFingerprintPattern.MatchString(fingerprint) || !w.pairAnchor.CompareAndSwap(nil, &fingerprint) {
		return ErrUploadJournal
	}
	return nil
}
func (w *UploadWorkflow) pairJournalCurrent() bool {
	p := w.pairAnchor.Load()
	if p == nil {
		return false
	}
	got, e := ScheduledPairJournalFingerprint(w.journalPath, false)
	return e == nil && got == *p
}
func (w *UploadWorkflow) openCheckedJournal(account string) (*UploadJournal, error) {
	j, e := OpenUploadJournal(w.journalPath, account)
	if e != nil {
		return nil, e
	}
	if p := w.pairAnchor.Load(); p != nil {
		if e = j.requireAnchor(*p); e != nil {
			_ = j.Close()
			return nil, e
		}
	}
	return j, nil
}

func (w *UploadWorkflow) clearReview() {
	if w.review != nil {
		clear(w.review.data)
		w.review = nil
	}
	if w.fill != nil {
		w.fill.clear()
		w.fill = nil
	}
}
func (w *UploadWorkflow) dropPending() {
	if w.pending != nil {
		w.pending.cancel()
		w.pending.consent.cancel()
		w.pending.code = ""
		if r := w.pending.read; r != nil {
			r.mu.Lock()
			r.token = ""
			r.consumed = true
			r.mu.Unlock()
		}
		w.pending = nil
	}
}
func (w *UploadWorkflow) prune() {
	now := time.Now()
	if w.pending != nil && (w.pending.ctx.Err() != nil || !w.base.stillConnected(w.pending.original)) {
		w.dropPending()
	}
	if w.active != nil && (w.active.ctx.Err() != nil || !w.base.stillConnected(w.active.base)) {
		w.active.cancel()
		w.active = nil
		w.clearReview()
	}
	if w.review != nil && !now.Before(w.review.expires) {
		w.clearReview()
	}
	if w.fill != nil && !now.Before(w.fill.expires) {
		w.clearReview()
	}
}
func (w *UploadWorkflow) Begin(owner, session string) (UploadStep, error) {
	if w.pairAnchor.Load() != nil && !w.pairJournalCurrent() {
		return UploadStep{}, ErrUploadJournal
	}
	original, e := w.base.current(owner)
	if e != nil {
		return UploadStep{}, e
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	if w.pending != nil || w.active != nil {
		return UploadStep{}, ErrConnectionBusy
	}
	if !w.base.stillConnected(original) {
		return UploadStep{}, ErrDisconnected
	}
	consent, e := w.readOAuth.begin(session)
	if e != nil {
		return UploadStep{}, e
	}
	ctx, cancel := context.WithTimeout(original.ctx, 10*time.Minute)
	w.pending = &uploadPending{owner: owner, session: session, original: original, consent: consent, phase: "read", ctx: ctx, cancel: cancel}
	return UploadStep{Phase: "read", AuthorizationURL: consent.URL}, nil
}
func (w *UploadWorkflow) Stage(state, code string) error {
	if len(state) != 43 || len(code) > 8192 || !tokenPattern.MatchString(code) {
		return ErrConsent
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	p := w.pending
	if p == nil || p.working || p.code != "" || subtle.ConstantTimeCompare([]byte(state), []byte(p.consent.state)) != 1 {
		return ErrConsent
	}
	p.code = code
	return nil
}
func (w *UploadWorkflow) Advance(ctx context.Context, owner, session string) (UploadStep, error) {
	w.mu.Lock()
	w.prune()
	p := w.pending
	if p == nil || p.owner != owner || p.session != session || p.code == "" || p.working {
		w.mu.Unlock()
		return UploadStep{}, ErrConsent
	}
	code := p.code
	p.code = ""
	p.working = true
	w.mu.Unlock()
	call, done := linkedContext(ctx, p.ctx)
	defer done()
	grant, e := p.consent.exchange(call, session, p.consent.state, code)
	if e != nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.pending == p {
			w.dropPending()
		}
		return UploadStep{}, e
	}
	if p.phase == "read" {
		next, e := w.writeOAuth.begin(session)
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.pending != p || p.ctx.Err() != nil {
			return UploadStep{}, ErrDisconnected
		}
		if e != nil {
			w.dropPending()
			return UploadStep{}, e
		}
		p.consent = next
		p.read = grant
		p.phase = "write"
		p.working = false
		return UploadStep{Phase: "write", AuthorizationURL: next.URL}, nil
	}
	pair, e := bindPairedGrants(p.read, grant)
	var uploader *CreateOnlyUploader
	var target item
	if e == nil {
		cfg := w.base.cfg
		cfg.Token = pair.read
		cfg.FolderID = p.original.client.folder
		var scope *Client
		scope, e = New(cfg)
		if e == nil {
			scope.ceiling = p.original.client.ceiling
			uploader, e = NewCreateOnlyUploader(scope, pair.write, w.uploadOrigin, w.uploadTransport)
		}
		if e == nil {
			target, e = scope.beneath(call, cfg.FolderID)
		}
		if e == nil && target.Folder == nil {
			e = ErrOutsideFolder
		}
		if e == nil {
			var j *UploadJournal
			j, e = w.openCheckedJournal(pair.accountBinding)
			if e == nil {
				e = j.Close()
			}
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending != p || p.ctx.Err() != nil || !w.base.stillConnected(p.original) {
		return UploadStep{}, ErrDisconnected
	}
	live := call.Err() == nil
	w.dropPending()
	if e != nil {
		return UploadStep{}, e
	}
	if !live {
		return UploadStep{}, ErrConsent
	}
	lease, end := context.WithDeadline(p.original.ctx, pair.expires)
	w.active = &uploadConnection{owner: owner, session: session, account: pair.accountBinding, folder: target.ID, folderName: target.Name, uploader: uploader, base: p.original, ctx: lease, cancel: end}
	return UploadStep{Phase: "connected"}, nil
}
func (w *UploadWorkflow) Status(owner, session string) UploadStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	out := UploadStatus{Available: true, Phase: "idle", MaximumBytes: maxDownloadBytes, PairAvailable: w.pairJournalCurrent(), PairConfigured: w.pairAnchor.Load() != nil}
	if a := w.active; a != nil && a.owner == owner && a.session == session {
		out.Phase = "connected"
		out.Folder = a.folderName
		out.Ready = !a.working
		return out
	}
	if p := w.pending; p != nil && p.owner == owner && p.session == session {
		out.Phase = p.phase
		out.Ready = !p.working && p.code != ""
	}
	return out
}
func (w *UploadWorkflow) Disconnect(owner string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	if p := w.pending; p != nil {
		if p.owner != owner {
			return ErrDisconnected
		}
		w.dropPending()
	}
	if a := w.active; a != nil {
		if a.owner != owner {
			return ErrDisconnected
		}
		a.cancel()
		w.active = nil
		w.clearReview()
	}
	return nil
}
func (w *UploadWorkflow) Preview(owner, session, name string, data []byte) (UploadReview, error) {
	if !validNewName(name) || len(data) < 1 || len(data) > maxDownloadBytes {
		return UploadReview{}, ErrUploadInvalid
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	a := w.active
	if a == nil || a.owner != owner || a.session != session {
		return UploadReview{}, ErrDisconnected
	}
	if a.working || w.review != nil || w.fill != nil {
		return UploadReview{}, ErrConnectionBusy
	}
	id, e := nonce()
	if e != nil {
		return UploadReview{}, e
	}
	payload := append([]byte(nil), data...)
	hash := sha256.Sum256(payload)
	reviewed := UploadReview{ID: id, Folder: a.folderName, Name: name, SHA256: hex.EncodeToString(hash[:]), Size: len(payload)}
	w.review = &stagedUpload{public: reviewed, data: payload, forConnection: a, expires: time.Now().Add(3 * time.Minute)}
	return reviewed, nil
}
func (w *UploadWorkflow) CancelReview(owner, session, reviewID string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	if !w.reviewMatches(owner, session, reviewID) {
		return ErrConsent
	}
	w.clearReview()
	return nil
}
func (w *UploadWorkflow) reviewMatches(owner, session, reviewID string) bool {
	return w.review != nil && w.active != nil && w.active.owner == owner && w.active.session == session && !w.active.working &&
		w.review.forConnection == w.active && len(reviewID) == 43 && subtle.ConstantTimeCompare([]byte(reviewID), []byte(w.review.public.ID)) == 1
}
func (w *UploadWorkflow) Commit(ctx context.Context, owner, session, reviewID string) (UploadReceipt, error) {
	w.mu.Lock()
	w.prune()
	if !w.reviewMatches(owner, session, reviewID) {
		w.mu.Unlock()
		return UploadReceipt{}, ErrConsent
	}
	a, review := w.active, w.review
	w.review = nil
	a.working = true
	w.mu.Unlock()
	defer clear(review.data)
	defer func() { w.mu.Lock(); a.working = false; w.mu.Unlock() }()
	if !w.base.stillConnected(a.base) {
		return UploadReceipt{}, ErrDisconnected
	}
	call, done := linkedContext(ctx, a.ctx)
	defer done()
	j, e := w.openCheckedJournal(a.account)
	if e != nil {
		return UploadReceipt{}, e
	}
	defer j.Close()
	out, e := a.uploader.CreateDurable(call, j, a.folder, review.public.Name, review.data)
	if e != nil {
		return UploadReceipt{}, e
	}
	if !w.base.stillConnected(a.base) || a.ctx.Err() != nil {
		return UploadReceipt{}, ErrDisconnected
	}
	return UploadReceipt{Name: out.Name, SHA256: out.SHA256, Size: out.Size}, nil
}
