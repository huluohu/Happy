package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/filebrowser"
)

// FileBrowserCapability is deliberately a three-boolean public projection. It
// grants neither file authority nor proof of an initializer's original result.
type FileBrowserCapability struct {
	Available   bool `json:"available"`
	Initialized bool `json:"initialized"`
	Blocked     bool `json:"blocked"`
}

func (g *Gateway) FileBrowserCapability(p Principal) FileBrowserCapability {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fileBrowserCapabilityLocked(p)
}

// The Snapshot caller already owns g.mu and has authorized its principal.
// This helper reads only memory, using gateway -> Store lock order.
func (g *Gateway) fileBrowserCapabilityLocked(p Principal) FileBrowserCapability {
	_, ready := g.fileBrowserReadyStoreLocked()
	moduleBlocked, moduleClosed := false, false
	if g.fileBrowser != nil {
		moduleBlocked, moduleClosed = g.fileBrowser.AuthorityState()
	}
	eligible := !g.closed && g.state.Identity != nil && p.Role == "owner" && !p.Scoped && g.authorizeLocked(p, false) == nil
	return FileBrowserCapability{
		Available:   eligible && (runtime.GOOS == "darwin" || runtime.GOOS == "linux"),
		Initialized: ready,
		Blocked:     g.closed || g.state.WriteBlocked || g.fileBrowserFailed || moduleBlocked || moduleClosed || g.state.PrivateFiles != nil && !ready,
	}
}

// currentFileBrowser opens only the accepted ready companion. Admission and
// publication are memory-only under g.mu; custody, cleanup and Close never are.
// An opening/failing store is not replaced by an empty catalog or a retry.
func (g *Gateway) currentFileBrowser() (*filebrowser.Store, error) {
	g.mu.Lock()
	id, ready := g.fileBrowserReadyStoreLocked()
	if !ready {
		g.mu.Unlock()
		return nil, fileError("files_conflict")
	}
	if g.fileBrowserFailed {
		g.mu.Unlock()
		return nil, fileError("files_storage_unavailable")
	}
	if g.fileBrowser != nil {
		s := g.fileBrowser
		g.mu.Unlock()
		return s, nil
	}
	if g.fileBrowserOpening {
		g.mu.Unlock()
		return nil, fileError("files_busy")
	}
	g.fileBrowserOpening = true
	g.fileBrowserWorkers.Add(1)
	root := filepath.Join(filepath.Dir(g.path), privateFileRootName)
	open := g.fileOpen
	if open == nil {
		open = OpenPrivateFileStorage
	}
	g.mu.Unlock()
	defer g.fileBrowserWorkers.Done()
	storage, e := open(root)
	var s *filebrowser.Store
	if e == nil {
		s, e = filebrowser.Open(storage, id)
		if e != nil {
			_ = storage.Close()
		}
	}
	g.mu.Lock()
	current, ready := g.fileBrowserReadyStoreLocked()
	g.fileBrowserOpening = false
	if e != nil {
		g.fileBrowserFailed = true
		g.invalidateFileAccessLocked()
		g.mu.Unlock()
		return nil, fileError("files_storage_unavailable")
	}
	if !ready || current != id {
		g.mu.Unlock()
		_ = s.Close()
		return nil, fileError("files_storage_unavailable")
	}
	g.fileBrowser = s
	for a := range g.fileAccesses {
		blocked, closed, unwatch := s.WatchAuthority(a.cancel)
		a.unwatch = unwatch
		a.store, a.moduleBlocked = s, blocked
		if blocked || closed {
			a.cancel()
		}
	}
	g.mu.Unlock()
	return s, nil
}

// fileAccess keeps immutable private claims and a process-local pointer binding.
// Its only callback is the Store's tiny memory-only admission, never stream I/O.
type fileAccess struct {
	guard                          privateFilesGuard
	ready, failed                  bool
	gateway                        *Gateway
	principal                      Principal
	owner, epoch, binding, storeID string
	version                        uint64
	ctx                            context.Context
	cancel                         context.CancelFunc
	unwatch                        func()
	store                          *filebrowser.Store
	moduleBlocked                  bool
}

var _ filebrowser.Access = (*fileAccess)(nil)

func fileError(code string) error              { return &filebrowser.Error{Code: code} }
func (a *fileAccess) OwnerID() string          { return a.owner }
func (a *fileAccess) IdentityEpoch() string    { return a.epoch }
func (a *fileAccess) IdentityVersion() uint64  { return a.version }
func (a *fileAccess) SessionBinding() string   { return a.binding }
func (a *fileAccess) Context() context.Context { return a.ctx }

// The caller may hold the server session mutex, preserving server -> gateway
// order. No store open, body/socket work or callback occurs during acquisition.
func (g *Gateway) AcquireFileAccess(p Principal) (filebrowser.Access, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Identity == nil || p.Role != "owner" || p.Scoped || g.authorizeLocked(p, false) != nil {
		return nil, fileError("files_forbidden")
	}
	id, ready := g.fileBrowserReadyStoreLocked()
	var guard privateFilesGuard
	if g.state.PrivateFiles != nil {
		guard = *g.state.PrivateFiles
	}
	current, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil || current.Role != "owner" || current.Scoped {
		return nil, fileError("files_forbidden")
	}
	ctx, cancel := context.WithDeadline(context.Background(), p.authority.expires)
	digest := sha256.Sum256([]byte("files-session-v1\x00" + p.authority.id))
	a := &fileAccess{guard: guard, ready: ready, failed: g.fileBrowserFailed, gateway: g, principal: p, owner: current.ID, epoch: g.state.Identity.Epoch(), version: g.state.Identity.Version(), binding: hex.EncodeToString(digest[:]), storeID: id, ctx: ctx, cancel: cancel}
	if g.fileAccesses == nil {
		g.fileAccesses = map[*fileAccess]struct{}{}
	}
	if g.fileBrowser != nil {
		blocked, closed, unwatch := g.fileBrowser.WatchAuthority(a.cancel)
		a.unwatch = unwatch
		a.store, a.moduleBlocked = g.fileBrowser, blocked
		if closed {
			unwatch()
			cancel()
			return nil, fileError("files_storage_unavailable")
		}
	}
	g.fileAccesses[a] = struct{}{}
	g.fileAccessWorkers.Add(1)
	go a.watch()
	return a, nil
}
func (a *fileAccess) validLocked() bool {
	g := a.gateway
	id, ready := g.fileBrowserReadyStoreLocked()
	if a.store != nil {
		if g.fileBrowser != a.store {
			return false
		}
		blocked, closed := a.store.AuthorityState()
		if closed || blocked != a.moduleBlocked {
			return false
		}
	}
	var guard privateFilesGuard
	if g.state.PrivateFiles != nil {
		guard = *g.state.PrivateFiles
	}
	return a.ctx.Err() == nil && ready == a.ready && guard == a.guard && id == a.storeID && g.fileBrowserFailed == a.failed && g.state.Identity != nil && g.state.Identity.Version() == a.version && g.state.Identity.Epoch() == a.epoch && g.authorizeLocked(a.principal, false) == nil
}
func (a *fileAccess) Check() error {
	if a.ctx.Err() != nil {
		return fileError("files_forbidden")
	}
	g := a.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.validLocked() {
		a.cancel()
		return fileError("files_forbidden")
	}
	return nil
}
func (a *fileAccess) AdmitMutation(callback func() error) error {
	if a.ctx.Err() != nil || callback == nil {
		return fileError("files_forbidden")
	}
	g := a.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	// A queued Check/admission must observe cancellation after acquiring g.mu.
	if !a.validLocked() {
		a.cancel()
		return fileError("files_forbidden")
	}
	if !a.ready || a.failed || a.moduleBlocked {
		return fileError("files_storage_uncertain")
	}
	return callback()
}
func (a *fileAccess) Close() {
	a.cancel()
	g := a.gateway
	g.mu.Lock()
	delete(g.fileAccesses, a)
	if a.unwatch != nil {
		a.unwatch()
		a.unwatch = nil
	}
	g.mu.Unlock()
}
func (a *fileAccess) watch() {
	defer a.gateway.fileAccessWorkers.Done()
	defer a.Close()
	ticker := time.NewTicker(filebrowser.LivenessInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			if a.Check() != nil {
				return
			}
		}
	}
}

// Called synchronously at canonical authority publication points. Cancellation
// only changes memory; any body Close/deadline interrupt is an asynchronous
// context callback, and file-worker joining belongs outside identity locks.
func (g *Gateway) invalidateFileAccessLocked() {
	g.pruneCloudflareDNSLocked()
	g.localAIPruneLocked() // Shared native identity/session invalidation; no join under mu.
	g.cloudAIPruneLocked()
	g.refreshDockerLocked()
	g.refreshTerminalLocked()
	g.pruneDevicePendingLocked()
	g.pruneDevicePlansLocked()
	g.cloudflaredPruneLocked()
	for a := range g.fileAccesses {
		if !a.validLocked() {
			a.cancel()
			delete(g.fileAccesses, a)
		}
	}
}

// The accepted module handler remains the single non-initialization protocol
// owner. Its current callback opens only already-ready custody outside locks.
func (g *Gateway) NewFileBrowserHandler(origin string, provider filebrowser.AccessProvider) (http.Handler, error) {
	return filebrowser.NewHandler(g.currentFileBrowser, origin, provider)
}
