//go:build happy_m25_native_proof && (linux || darwin)

package server

import (
	"context"
	"happy.local/happy/internal/core"
	"net/http"
	"os"
)

const anchoredReadyPath = "/api/files/folders/readiness"

// Private proof mux. The only Gateway was opened internally from the exact
// anchored state, not injected alongside a read callback. Default routing
// never calls this constructor.
func newAnchoredReadyProof(ctx context.Context, trusted *os.Root, data, host string) (http.Handler, func(), error) {
	current, e := core.OpenAnchoredHTTPReadProof(ctx, trusted, data)
	if e != nil {
		return nil, nil, e
	}
	s := New(current.OwnerGateway(), "", host, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
			len(r.Header.Values("Origin")) > 1 || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != s.origin) {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		switch {
		case r.Method == "GET" && (r.URL.Path == "/api/auth/mode" || r.URL.Path == "/api/state"),
			r.Method == "POST" && (r.URL.Path == "/api/login" || r.URL.Path == "/api/logout"):
			s.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != anchoredReadyPath {
			http.NotFound(w, r)
			return
		}
		fileResponseHeaders(w)
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 400, "files_invalid")
			return
		}
		select {
		case s.fileControls <- struct{}{}:
			defer func() { <-s.fileControls }()
		default:
			fileServerProblem(w, 429, "files_busy")
			return
		}
		p, ok := s.filePrincipal(r)
		if !ok || p.Role != "owner" || p.Scoped || p.IdentityEpoch == "" {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		protocol := r.Header.Values(privateFolderProtocolHeader)
		if len(protocol) != 1 || protocol[0] != "3" {
			fileServerProblem(w, 409, "files_protocol_incompatible")
			return
		}
		got, e := current.Ready(r.Context(), p)
		if e != nil {
			fileServerProblem(w, 503, "files_storage_unavailable")
			return
		}
		newest, ok := s.filePrincipal(r)
		if !ok || newest.Actor != p.Actor || newest.Session != p.Session || newest.IdentityEpoch != p.IdentityEpoch ||
			newest.AuthVersion != p.AuthVersion || r.Context().Err() != nil {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		fileServerJSON(w, 200, got)
	})
	return handler, current.Close, nil
}
