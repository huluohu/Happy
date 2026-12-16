package server

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"time"

	"happy.local/happy/internal/core"
)

const managedSMBSetupPath = "/api/smb-local/setup"

type NativeSMBSetupManager interface {
	SMBSetupView(core.Principal) (core.NativeSMBSetupView, error)
	SMBSetupReview(core.Principal, int) (core.NativeSMBSetupReview, error)
	SMBSetupConfirm(context.Context, core.Principal, int, string) (core.NativeSMBSetupView, error)
}
type nativeSMBSetupRoutes struct {
	manager NativeSMBSetupManager
	slot    chan struct{}
}

func (s *Server) ConfigureNativeSMBSetup(m NativeSMBSetupManager) bool {
	if !s.requireTLS || m == nil || s.nativeSMBSetup != nil || s.nativeSMBStatus != nil {
		return false
	}
	s.nativeSMBSetup = &nativeSMBSetupRoutes{m, make(chan struct{}, 1)}
	return true
}
func managedSMBSetupPathMatches(path string) bool {
	return path == managedSMBSetupPath || path == managedSMBSetupPath+"/review" || path == managedSMBSetupPath+"/confirm"
}

var smbSetupReviewID = regexp.MustCompile("^[0-9a-f]{48}$")
var smbSetupDirectoryID = regexp.MustCompile("^[0-9a-f]{64}$")

type nativeSMBDedicatedMigrator interface {
	SMBSetupMigrateDedicated(context.Context, core.Principal, int, string) (core.NativeSMBSetupView, error)
}
type nativeSMBWorkspaceRevoker interface {
	SMBSetupRevokeWorkspace(context.Context, core.Principal, int, string, string) (core.NativeSMBSetupView, error)
}
type nativeSMBWorkspaceConfirmer interface {
	SMBSetupConfirmWorkspace(context.Context, core.Principal, int, string, string) (core.NativeSMBSetupView, error)
}

func (s *Server) serveNativeSMBSetup(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) { fileServerProblem(w, status, code) }
	c := s.nativeSMBSetup
	if c == nil || !s.requireTLS || r.TLS == nil {
		fail(404, "smb_setup_unavailable")
		return
	}
	if r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
		fail(400, "smb_setup_invalid")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || len(site) == 1 && site[0] != "same-origin" && site[0] != "none" {
		fail(403, "smb_setup_forbidden")
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped || r.Method == http.MethodPost && !writeCapability(p) {
		fail(403, "smb_setup_forbidden")
		return
	}
	invalidBody := len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || fileInitHeaderPresent(r.Header, "Trailer") ||
		fileInitHeaderPresent(r.Header, "Content-Encoding") || fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range")
	result := func(v any, e error) {
		if e == nil {
			fileServerJSON(w, 200, v)
			return
		}
		switch e.Error() {
		case "smb_setup_conflict":
			fail(409, "smb_setup_conflict")
		case "smb_setup_unknown":
			fail(503, "smb_setup_unknown")
		default:
			fail(403, "smb_setup_forbidden")
		}
	}
	select {
	case c.slot <- struct{}{}:
		defer func() { <-c.slot }()
	default:
		fail(409, "smb_setup_conflict")
		return
	}
	if r.URL.Path == managedSMBSetupPath {
		if r.Method != http.MethodGet {
			fail(405, "smb_setup_method")
			return
		}
		if invalidBody || r.ContentLength != 0 {
			fail(400, "smb_setup_invalid")
			return
		}
		result(c.manager.SMBSetupView(p))
		return
	}
	if r.Method != http.MethodPost {
		fail(405, "smb_setup_method")
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
		fail(415, "smb_setup_invalid")
		return
	}
	if invalidBody || r.ContentLength < 1 || r.ContentLength > 512 {
		fail(400, "smb_setup_invalid")
		return
	}
	rc := http.NewResponseController(w)
	bound := time.Now().Add(5 * time.Second)
	if rc.SetReadDeadline(bound) != nil {
		fail(503, "smb_setup_unavailable")
		return
	}
	defer rc.SetReadDeadline(time.Time{})
	raw, e := io.ReadAll(io.LimitReader(r.Body, 513))
	if e != nil || int64(len(raw)) != r.ContentLength || len(r.Trailer) != 0 || r.Context().Err() != nil || !time.Now().Before(bound) {
		fail(400, "smb_setup_invalid")
		return
	}
	defer clear(raw)
	if r.URL.Path == managedSMBSetupPath+"/review" {
		var cmd struct {
			Revision int `json:"revision"`
		}
		if !decodeWebDAVControl(raw, &cmd) || (cmd.Revision != 0 && cmd.Revision != 1) {
			fail(400, "smb_setup_invalid")
			return
		}
		result(c.manager.SMBSetupReview(p, cmd.Revision))
		return
	}
	var migration struct {
		Revision  int    `json:"revision"`
		ID        string `json:"reviewId"`
		Confirm   bool   `json:"confirm"`
		Dedicated bool   `json:"confirmDedicatedMigration"`
	}
	if decodeWebDAVControl(raw, &migration) {
		manager, ok := c.manager.(nativeSMBDedicatedMigrator)
		if !ok || migration.Revision != 1 || !smbSetupReviewID.MatchString(migration.ID) ||
			!migration.Confirm || !migration.Dedicated {
			fail(400, "smb_setup_invalid")
			return
		}
		result(manager.SMBSetupMigrateDedicated(r.Context(), p, migration.Revision, migration.ID))
		return
	}
	var revoke struct {
		Revision  int    `json:"revision"`
		ID        string `json:"reviewId"`
		Confirm   bool   `json:"confirm"`
		Workspace string `json:"revokeWorkspaceWrites"`
	}
	if decodeWebDAVControl(raw, &revoke) {
		manager, ok := c.manager.(nativeSMBWorkspaceRevoker)
		if !ok || revoke.Revision != 1 || !smbSetupReviewID.MatchString(revoke.ID) || !revoke.Confirm || !smbSetupDirectoryID.MatchString(revoke.Workspace) {
			fail(400, "smb_setup_invalid")
			return
		}
		result(manager.SMBSetupRevokeWorkspace(r.Context(), p, revoke.Revision, revoke.ID, revoke.Workspace))
		return
	}
	var scoped struct {
		Revision  int    `json:"revision"`
		ID        string `json:"reviewId"`
		Confirm   bool   `json:"confirm"`
		Workspace string `json:"confirmWorkspaceWrites"`
	}
	if decodeWebDAVControl(raw, &scoped) {
		manager, ok := c.manager.(nativeSMBWorkspaceConfirmer)
		if !ok || scoped.Revision != 0 || !smbSetupReviewID.MatchString(scoped.ID) ||
			!scoped.Confirm || !smbSetupDirectoryID.MatchString(scoped.Workspace) {
			fail(400, "smb_setup_invalid")
			return
		}
		result(manager.SMBSetupConfirmWorkspace(r.Context(), p, scoped.Revision, scoped.ID, scoped.Workspace))
		return
	}
	var cmd struct {
		Revision int    `json:"revision"`
		ID       string `json:"reviewId"`
		Confirm  bool   `json:"confirm"`
	}
	if !decodeWebDAVControl(raw, &cmd) || cmd.Revision != 0 || !smbSetupReviewID.MatchString(cmd.ID) || !cmd.Confirm {
		fail(400, "smb_setup_invalid")
		return
	}
	result(c.manager.SMBSetupConfirm(r.Context(), p, cmd.Revision, cmd.ID))
}
