//go:build happy_m25_native_proof && (linux || darwin)

package server

import (
	"context"
	"net/http"
	"os"

	"happy.local/happy/internal/core"
)

func newLatestAnchoredHTTP(ctx context.Context, trust *os.Root, data, host string, history core.LatestAnchoredProofHistory) (http.Handler, func(), error) {
	owned, e := core.OpenLatestAnchoredHTTPProof(ctx, trust, data, history)
	if e != nil {
		return nil, nil, e
	}
	s := New(owned.OwnerGateway(), "", host, nil)
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host || r.URL.RawPath != "" || len(r.Header.Values("Origin")) > 1 ||
			(r.Header.Get("Origin") != "" && r.Header.Get("Origin") != s.origin) {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		switch {
		case r.Method == "GET" && r.URL.RawQuery == "" && (r.URL.Path == "/api/auth/mode" || r.URL.Path == "/api/state"),
			r.Method == "POST" && r.URL.RawQuery == "" && (r.URL.Path == "/api/login" || r.URL.Path == "/api/logout"):
			s.ServeHTTP(w, r)
		case r.URL.Path == privateFolderNavigationPath:
			s.privateFolderNavigation(w, r, func(ctx context.Context, p core.Principal, folder string) (privateFolderNavigationView, error) {
				v, e := owned.Read(ctx, p, folder)
				if e != nil {
					return privateFolderNavigationView{}, e
				}
				out := privateFolderNavigationView{Protocol: 3, Generation: v.Generation, Folder: privateFolderNavigationRow{v.View.Folder, v.View.Name, v.View.Revision},
					Parent: v.View.Parent, Files: make([]privateFolderNavigationFile, 0, len(v.View.Files))}
				for _, f := range v.View.Files {
					out.Files = append(out.Files, privateFolderNavigationFile{privateFolderNavigationRow{f.ID, f.Name, f.Revision}, f.Bytes})
				}
				return out, nil
			})
		default:
			http.NotFound(w, r)
		}
	})
	return mux, owned.Close, nil
}
