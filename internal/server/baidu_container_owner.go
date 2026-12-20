package server

import (
	"crypto/hmac"
	"net/http"
	"sync"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// Volatile per-product holder, written once at reviewed container startup.
// A standard regional provider, including the native profiles, never enters
// this path. The provider registry remains immutable after Serve starts.
type baiduContainerOwner struct {
	bootstrap baiduContainerBootstrap
	mu        sync.Mutex
	current   *baiduContainerOwnerConnection
	// Set only by the qualified startup path, before serving HTTP.
	syncEnrollment bool
}
type baiduContainerOwnerConnection struct {
	owner     string
	provider  *cloudstorage.BrowserConnection
	selection *managedBaiduSelection
	access    baiduContainerAccess
	retire    func()
}

func (b *baiduContainerOwner) get(owner string) *baiduContainerOwnerConnection {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current != nil && b.current.owner == owner {
		return b.current
	}
	return nil
}

func (b *baiduContainerOwner) detach(owner string) {
	if owner == "" {
		return
	}
	b.mu.Lock()
	b.bootstrap.retire(owner)
	var retire func()
	if b.current != nil && b.current.owner == owner {
		b.current.provider.Disconnect(owner)
		retire = b.current.retire
		b.current = nil
	}
	b.mu.Unlock()
	if retire != nil {
		retire()
	}
}

// regionalBaiduContainerEnrollment is called only after the normal
// management TLS, tracked local session and owner checks. It cannot accept
// provider keys, folders, arbitrary URLs or codes over HTTP.
func (b *baiduContainerOwner) enrollment(w http.ResponseWriter, r *http.Request, p core.Principal, action string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 || r.Context().Err() != nil {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	access := baiduContainerReadOnly
	if action == "setup/container/sync/prepare" || action == "setup/container/sync/confirm" {
		if !b.syncEnrollment {
			problem(w, http.StatusNotFound, "not_found")
			return
		}
		access = baiduContainerSync
	}
	now := time.Now()
	switch action {
	case "setup/container/prepare", "setup/container/sync/prepare":
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.current != nil {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		ticket, ok := b.bootstrap.beginAccess(p.Session, access, now)
		if !ok {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		write(w, http.StatusOK, struct {
			Ticket string `json:"ticket"`
		}{ticket})
	case "setup/container/confirm", "setup/container/sync/confirm":
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.current != nil {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		c := b.bootstrap.takeAccess(p.Session, access, now)
		if c == nil {
			problem(w, http.StatusPreconditionFailed, "cloud_storage_unavailable")
			return
		}
		if access == baiduContainerSync && c.provider.BaiduSetupStatus(p.Session).WriteCustody != "ready" {
			retireBaiduContainerStaged(c)
			problem(w, http.StatusPreconditionFailed, "cloud_storage_unavailable")
			return
		}
		b.current = &baiduContainerOwnerConnection{owner: p.Session, provider: c.provider, retire: c.retire, access: c.access,
			selection: &managedBaiduSelection{key: newStampKey(), containerSync: c.access == baiduContainerSync, container: true}}
		write(w, http.StatusOK, struct {
			Configured bool `json:"configured"`
		}{true})
	case "setup/container/cancel":
		b.detach(p.Session)
		w.WriteHeader(http.StatusNoContent)
	default:
		problem(w, http.StatusNotFound, "not_found")
	}
}

// reset retires a reviewed disconnected setup, not a live grant. The
// selection lock pairs this check with begin() so that a concurrent consent
// either starts first (and prevents reset) or cannot use the retired setup.
func (b *baiduContainerOwner) reset(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Selection string `json:"selection"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	c := b.get(p.Session)
	if c == nil || len(in.Selection) != 43 {
		problem(w, http.StatusPreconditionFailed, "cloud_storage_unavailable")
		return
	}
	m := c.selection
	m.mu.Lock()
	b.mu.Lock()
	state := c.provider.Status(p.Session)
	if b.current != c || !m.container || m.retired || state.Connected || state.Awaiting || state.Authorized ||
		r.Context().Err() != nil || !hmac.Equal([]byte(in.Selection), []byte(m.revisionLocked(p.Session))) {
		b.mu.Unlock()
		m.mu.Unlock()
		problem(w, http.StatusPreconditionFailed, "cloud_storage_unavailable")
		return
	}
	m.retired = true
	b.current = nil
	b.mu.Unlock()
	m.mu.Unlock()
	c.provider.Disconnect(p.Session)
	if c.retire != nil {
		c.retire()
	}
	w.WriteHeader(http.StatusNoContent)
}
