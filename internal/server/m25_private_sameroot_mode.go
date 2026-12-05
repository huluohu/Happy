//go:build happy_m25_native_proof

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"io"
	"net/http"
	"strings"
	"time"
)

type movedHTTPPreviewRequest struct {
	Folder              string `json:"folder"`
	Source              string `json:"source"`
	Destination         string `json:"destination"`
	FolderRevision      uint64 `json:"folderRevision"`
	SourceRevision      uint64 `json:"sourceRevision"`
	DestinationRevision uint64 `json:"destinationRevision"`
	Generation          uint64 `json:"generation"`
}
type movedHTTPConfirmation struct {
	Plan        string `json:"planId"`
	Digest      string `json:"reviewDigest"`
	Acknowledge bool   `json:"acknowledge"`
}
type movedHTTPReviewReply struct {
	movedHTTPPreviewRequest
	Plan    string    `json:"planId"`
	Digest  string    `json:"reviewDigest"`
	Expires time.Time `json:"expiresAt"`
}
type movedHTTPResult struct {
	Receipt    string `json:"receiptId"`
	Status     string `json:"status"`
	Generation uint64 `json:"generation"`
}

const movedHTTPPreviewPath = "/api/files/folders/move/preview"
const movedHTTPExecutePath = "/api/files/folders/move/execute"

// Proof-tag unregistered handler. No public server owns the native write lease.
func (s *Server) movedHTTPWrite(w http.ResponseWriter, r *http.Request, x *core.MovedHTTPWriteProof) {
	fail := func(n int, code string) { fileServerProblem(w, n, code) }
	fileResponseHeaders(w)
	p, ok := s.filePrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped || p.IdentityEpoch == "" || r.Host != s.host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		fail(403, "files_forbidden")
		return
	}
	wire := r.Header.Values(privateFolderProtocolHeader)
	if len(wire) != 1 || wire[0] != "3" {
		fail(409, "files_protocol_incompatible")
		return
	}
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.ContentLength <= 0 || r.ContentLength > 1024 || x == nil ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Body == nil {
		fail(400, "files_invalid")
		return
	}
	if r.URL.Path != movedHTTPPreviewPath && r.URL.Path != movedHTTPExecutePath {
		fail(404, "files_not_found")
		return
	}
	data, e := io.ReadAll(io.LimitReader(r.Body, 1025))
	exact := func(v any) bool {
		if e != nil || len(data) > 1024 || json.Unmarshal(data, v) != nil {
			return false
		}
		canonical, e := json.Marshal(v)
		return e == nil && bytes.Equal(data, canonical)
	}
	if r.URL.Path == movedHTTPPreviewPath {
		var q movedHTTPPreviewRequest
		if !exact(&q) || q.Folder == "root" || !validPrivateFolderID(q.Folder, true) || !validPrivateFolderID(q.Source, true) || !validPrivateFolderID(q.Destination, true) ||
			q.Source == q.Destination || q.Generation == 0 || q.Generation > fb.MaxSafeInteger || q.FolderRevision == 0 || q.FolderRevision > fb.MaxSafeInteger ||
			q.SourceRevision == 0 || q.SourceRevision > fb.MaxSafeInteger || q.DestinationRevision == 0 || q.DestinationRevision > fb.MaxSafeInteger {
			fail(400, "files_invalid")
			return
		}
		got, d, e := x.Preview(r.Context(), p, fb.NativeMoveHTTPDescription{Folder: q.Folder, Source: q.Source, Destination: q.Destination,
			FolderRevision: q.FolderRevision, SourceRevision: q.SourceRevision, DestinationRevision: q.DestinationRevision, Generation: q.Generation})
		if e != nil {
			fail(409, "files_conflict")
			return
		}
		if s.gateway.CheckPrincipal(p) != nil {
			fail(403, "files_forbidden")
			return
		}
		fileServerJSON(w, 200, movedHTTPReviewReply{q, got.ID, hex.EncodeToString(d[:]), got.Expires})
		return
	}
	var q movedHTTPConfirmation
	if !exact(&q) || !q.Acknowledge || len(q.Plan) != 34 || !strings.HasPrefix(q.Plan, "p-") || len(q.Digest) != 64 {
		fail(400, "files_invalid")
		return
	}
	for _, c := range q.Plan[2:] + q.Digest {
		if !strings.ContainsRune("0123456789abcdef", c) {
			fail(400, "files_invalid")
			return
		}
	}
	raw, e := hex.DecodeString(q.Digest)
	if e != nil {
		fail(400, "files_invalid")
		return
	}
	var digest [32]byte
	copy(digest[:], raw)
	got, e := x.Confirm(r.Context(), p, q.Plan, digest)
	if e != nil {
		if e.Error() == "files_storage_uncertain" {
			fail(503, "files_storage_uncertain")
			return
		}
		fail(409, "files_conflict")
		return
	}
	if s.gateway.CheckPrincipal(p) != nil {
		fail(403, "files_forbidden")
		return
	}
	fileServerJSON(w, 200, movedHTTPResult{got.ID, got.Status, got.Generation})
}

// Explicit proof-only ServeHTTP lifetime. Production Server.New/ServeHTTP
// does not acquire or register this mux. It cannot listen on its own.
func (s *Server) newPrivateSameRootFolderMux(writer *core.MovedHTTPWriteProof) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case privateFolderNavigationPath:
			s.privateFolderNavigation(w, r, func(ctx context.Context, p core.Principal, folder string) (privateFolderNavigationView, error) {
				seen, e := writer.ReadSameRoot(ctx, p, folder)
				if e != nil {
					return privateFolderNavigationView{}, e
				}
				view := seen.View
				result := privateFolderNavigationView{3, seen.Generation, privateFolderNavigationRow{view.Folder, view.Name, view.Revision}, view.Parent, []privateFolderNavigationFile{}}
				for _, v := range view.Files {
					result.Files = append(result.Files, privateFolderNavigationFile{privateFolderNavigationRow{v.ID, v.Name, v.Revision}, v.Bytes})
				}
				return result, nil
			})
		case movedHTTPPreviewPath, movedHTTPExecutePath:
			s.movedHTTPWrite(w, r, writer)
		default:
			fileServerProblem(w, 404, "files_not_found")
		}
	})
}
