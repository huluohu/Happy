package server

import (
	"context"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
)

type storageCapacityReadFunc func(context.Context, core.Principal) (core.StorageCapacityReport, error)

func (s *Server) serveStorageCapacity(w http.ResponseWriter, r *http.Request, p core.Principal, read storageCapacityReadFunc) {
	if r.Method != http.MethodGet {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if r.URL.RawQuery != "" {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	// Inspect at most one byte, including unknown-length/chunked GET bodies.
	if r.Body != nil {
		var b [1]byte
		n, err := io.ReadFull(r.Body, b[:])
		if n != 0 || err != io.EOF {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
	}
	if !s.storageCapacitySessionMatches(r, p) {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	report, err := read(r.Context(), p)
	if !s.storageCapacitySessionMatches(r, p) {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		s.err(w, err)
		return
	}
	write(w, http.StatusOK, report)
}

// Recheck the originating HTTP session, not merely core principal authority:
// bootstrap-token sessions have no identity grant for the core to retire.
// Neither body IO nor the capacity probe runs under this short session lock.
func (s *Server) storageCapacitySessionMatches(r *http.Request, p core.Principal) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accountSessionLocked(r, p)
}
