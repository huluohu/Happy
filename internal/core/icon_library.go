package core

import (
	"crypto/sha256"
	"encoding/hex"
	"happy.local/happy/internal/iconlibrary"
	"net/http"
	"strconv"
)

// The gateway already owns the exclusive data-directory lifetime lock. Failure
// of this optional private store must not turn into an empty volatile catalog.
func (g *Gateway) openIconLibrary() {
	storage, e := OpenIconLibraryStorage(g.path + ".icons.json")
	if e != nil {
		return
	}
	builtins, e := ownedIconBuiltins()
	if e != nil {
		_ = storage.Close()
		return
	}
	store, e := iconlibrary.Open(storage, builtins)
	if e != nil {
		_ = storage.Close()
		return
	}
	g.iconLibrary = store
}

// WithIconLibraryAccess holds the current identity authorization lease through
// the store operation. The lock order is gateway identity, then icon store.
func (g *Gateway) WithIconLibraryAccess(p Principal, operation func(iconlibrary.Access) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if operation == nil || g.authorizeLocked(p, false) != nil || g.state.Identity == nil || p.authority == nil {
		return iconlibrary.ErrForbidden
	}
	digest := sha256.Sum256([]byte(p.authority.id + ":" + strconv.FormatUint(g.state.Identity.Version(), 10)))
	return operation(iconlibrary.Access{Subject: p.Actor, Binding: hex.EncodeToString(digest[:]), CanRead: true, CanManage: p.Role == "owner" && !p.Scoped && !g.state.WriteBlocked})
}
func (g *Gateway) CanManageIcons(p Principal) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.iconLibrary != nil && g.state.Identity != nil && !g.state.WriteBlocked && p.Role == "owner" && !p.Scoped && g.authorizeLocked(p, false) == nil
}

// NewIconLibraryHandler is constructed once so the module admission budget is
// shared by all requests. Store lifetime remains owned exclusively by Gateway.
func (g *Gateway) NewIconLibraryHandler(origin string, lease iconlibrary.AccessLease) (http.Handler, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.iconLibrary == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("{\"code\":\"icon_storage_unavailable\"}\n"))
		}), nil
	}
	return iconlibrary.NewHandler(g.iconLibrary, origin, lease)
}
