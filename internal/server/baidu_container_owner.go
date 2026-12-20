package server

import (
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
}
type baiduContainerOwnerConnection struct {
	owner     string
	provider  *cloudstorage.BrowserConnection
	selection *managedBaiduSelection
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if owner == "" {
		return
	}
	b.bootstrap.retire(owner)
	if b.current != nil && b.current.owner == owner {
		b.current.provider.Disconnect(owner)
		b.current = nil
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
	now := time.Now()
	switch action {
	case "setup/container/prepare":
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.current != nil {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		ticket, ok := b.bootstrap.begin(p.Session, now)
		if !ok {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		write(w, http.StatusOK, struct {
			Ticket string `json:"ticket"`
		}{ticket})
	case "setup/container/confirm":
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.current != nil {
			problem(w, http.StatusConflict, "cloud_storage_unavailable")
			return
		}
		c := b.bootstrap.take(p.Session, now)
		if c == nil {
			problem(w, http.StatusPreconditionFailed, "cloud_storage_unavailable")
			return
		}
		b.current = &baiduContainerOwnerConnection{owner: p.Session, provider: c,
			selection: &managedBaiduSelection{key: newStampKey()}}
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
