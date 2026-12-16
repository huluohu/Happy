package onedrive

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var ErrDisconnected = errors.New("onedrive is not connected")
var ErrConnectionBusy = errors.New("onedrive already has a pending or active connection")

type ConnectionStatus struct {
	Connected        bool   `json:"connected"`
	AwaitingCallback bool   `json:"awaitingCallback"`
	ReadyToConfirm   bool   `json:"readyToConfirm"`
	Folder           string `json:"folder,omitempty"`
	ScheduleFolder   string `json:"scheduleFolder,omitempty"`
}

type pendingGrant struct {
	owner, session string
	consent        *Consent
	code           string
	exchanging     bool
	ctx            context.Context
	cancel         context.CancelFunc
}
type currentGrant struct {
	owner, session, folderName string
	scheduleAllowed            bool
	client                     *Client
	ctx                        context.Context
	cancel                     context.CancelFunc
	importReview               *fileImportReview
	readKey                    [32]byte
}

// Connection is an explicitly session-scoped, in-memory connection. It never
// retains an authorization code or access token across process restart.
type Connection struct {
	oauth      *OAuth
	cfg        Config
	mu         sync.Mutex
	pending    *pendingGrant
	active     *currentGrant
	exportBusy atomic.Bool
}

func NewConnection(o *OAuth, cfg Config) (*Connection, error) {
	if o == nil || cfg.Token != "" {
		return nil, ErrConsent
	}
	test := cfg
	test.Token = "validation"
	if _, e := New(test); e != nil {
		return nil, e
	}
	return &Connection{oauth: o, cfg: cfg}, nil
}
func (c *Connection) prune() {
	if c.pending != nil && c.pending.ctx.Err() != nil {
		c.dropPending()
	}
	if c.active != nil && c.active.ctx.Err() != nil {
		c.active.cancel()
		c.active = nil
	}
}
func (c *Connection) dropPending() {
	c.pending.cancel()
	c.pending.consent.Cancel()
	c.pending.code = ""
	c.pending = nil
}
func (c *Connection) Begin(owner, session string) (string, error) {
	if owner == "" || session == "" {
		return "", ErrConsent
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	if c.pending != nil || c.active != nil {
		return "", ErrConnectionBusy
	}
	consent, e := c.oauth.Start(session)
	if e != nil {
		return "", e
	}
	ctx, cancel := context.WithDeadline(context.Background(), consent.expires)
	c.pending = &pendingGrant{owner: owner, session: session, consent: consent, ctx: ctx, cancel: cancel}
	return consent.URL, nil
}

// Stage records the exact callback once. Only the original management
// session, via Confirm, can exchange it or contact Graph.
func (c *Connection) Stage(state, code string) error {
	if len(state) != 43 || len(code) > 8192 || !tokenPattern.MatchString(code) {
		return ErrConsent
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	p := c.pending
	if p == nil || p.code != "" || p.exchanging || subtle.ConstantTimeCompare([]byte(state), []byte(p.consent.state)) != 1 {
		return ErrConsent
	}
	p.code = code
	return nil
}

// Confirm finishes the pending grant and admits only the operator-provisioned
// exact drive/folder after its current Graph type and binding are checked.
func (c *Connection) Confirm(ctx context.Context, owner, session string) error {
	c.mu.Lock()
	c.prune()
	p := c.pending
	if p == nil || p.owner != owner || p.session != session || p.code == "" || p.exchanging {
		c.mu.Unlock()
		return ErrConsent
	}
	p.exchanging = true
	code := p.code
	p.code = ""
	c.mu.Unlock()
	scoped, cancel := linkedContext(ctx, p.ctx)
	defer cancel()
	grant, e := p.consent.Exchange(scoped, session, p.consent.state, code)
	var client *Client
	var root item
	if e == nil {
		cfg := c.cfg
		cfg.Token = grant.AccessToken
		client, e = New(cfg)
	}
	if e == nil {
		root, e = client.beneath(scoped, c.cfg.FolderID)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != p {
		return ErrDisconnected
	}
	live := scoped.Err() == nil
	c.dropPending()
	if e != nil {
		return e
	}
	if !live || ctx.Err() != nil || !time.Now().Before(grant.ExpiresAt) {
		return ErrConsent
	}
	var readKey [32]byte
	if _, e := rand.Read(readKey[:]); e != nil {
		return ErrConsent
	}
	lease, end := context.WithDeadline(context.Background(), grant.ExpiresAt)
	c.active = &currentGrant{owner: owner, session: session, scheduleAllowed: eligibleScheduleFolder(root), folderName: root.Name, client: client, ctx: lease, cancel: end, readKey: readKey}
	return nil
}
func (c *Connection) Status(owner, session string) ConnectionStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	if c.active != nil && c.active.owner == owner {
		status := ConnectionStatus{Connected: true, Folder: c.active.folderName}
		if c.active.scheduleAllowed && c.active.session == session {
			status.ScheduleFolder = c.active.client.folder
		}
		return status
	}
	if c.pending != nil && c.pending.owner == owner && c.pending.session == session {
		return ConnectionStatus{AwaitingCallback: !c.pending.exchanging && c.pending.code == "", ReadyToConfirm: !c.pending.exchanging && c.pending.code != ""}
	}
	return ConnectionStatus{}
}
func (c *Connection) Disconnect(owner string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	if c.pending != nil {
		if c.pending.owner != owner {
			return ErrDisconnected
		}
		c.dropPending()
	}
	if c.active != nil {
		if c.active.owner != owner {
			return ErrDisconnected
		}
		c.active.cancel()
		c.active = nil
	}
	return nil
}
func linkedContext(req, lease context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(req, 15*time.Second)
	stop := context.AfterFunc(lease, cancel)
	if lease.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}
func (c *Connection) current(owner string) (*currentGrant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	if owner == "" || c.active == nil || c.active.owner != owner {
		return nil, ErrDisconnected
	}
	return c.active, nil
}
func (c *Connection) stillConnected(g *currentGrant) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active == g && g.ctx.Err() == nil
}
func (c *Connection) List(ctx context.Context, owner, folder string) ([]Entry, error) {
	entries, _, err := c.ListWithReadReview(ctx, owner, "", folder)
	return entries, err
}

// NarrowFolder changes the active local access boundary to a child of the
// current scope. Reconnecting is required to return to the configured root.
// All new reads also retain the original ceiling as an ancestry constraint.
func (c *Connection) NarrowFolder(ctx context.Context, owner, folder string) error {
	g, e := c.current(owner)
	if e != nil {
		return e
	}
	if folder == "" || folder == g.client.folder {
		return ErrOutsideFolder
	}
	call, done := linkedContext(ctx, g.ctx)
	defer done()
	current, e := g.client.beneath(call, folder)
	if e != nil {
		return e
	}
	if current.Folder == nil {
		return ErrOutsideFolder
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != g || g.ctx.Err() != nil || call.Err() != nil {
		return ErrDisconnected
	}
	deadline, ok := g.ctx.Deadline()
	if !ok {
		return ErrDisconnected
	}
	scoped := *g.client
	scoped.folder = folder
	var readKey [32]byte
	if _, e := rand.Read(readKey[:]); e != nil {
		return ErrConsent
	}
	lease, end := context.WithDeadline(context.Background(), deadline)
	c.active = &currentGrant{owner: owner, session: g.session, scheduleAllowed: eligibleScheduleFolder(current), folderName: current.Name, client: &scoped, ctx: lease, cancel: end, readKey: readKey}
	g.cancel()
	return nil
}

func (c *Connection) Download(ctx context.Context, owner, id string) (Download, error) {
	g, e := c.current(owner)
	if e != nil {
		return Download{}, e
	}
	call, done := linkedContext(ctx, g.ctx)
	defer done()
	out, e := g.client.Download(call, id)
	if !c.stillConnected(g) {
		return Download{}, ErrDisconnected
	}
	return out, e
}
