package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/onedrive"
)

// ConfigureOneDrive is called once before serving with a locally provisioned
// connection profile. This does not start OAuth or make any provider request.
func (s *Server) ConfigureOneDrive(c *onedrive.Connection, interval ...time.Duration) error {
	if c == nil || s.oneDrive != nil || !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" {
		return errors.New("onedrive_requires_enrolled_https")
	}
	if len(interval) > 1 || (len(interval) == 1 && (interval[0] <= 0 || interval[0] > storageScheduleInterval)) {
		return errors.New("onedrive_invalid_schedule_interval")
	}
	if len(interval) == 1 {
		s.storageScheduleInterval = interval[0]
	}
	s.oneDrive = c
	s.oneDriveControls = make(chan struct{}, 2)
	return nil
}

func (s *Server) oneDriveCallback(w http.ResponseWriter, r *http.Request) {
	if !s.requireTLS || r.TLS == nil {
		problem(w, 403, "tls_required")
		return
	}
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.URL.RawQuery) > 12000 {
		problem(w, 400, "onedrive_callback_invalid")
		return
	}
	// The provider redirect has no SameSite=Strict management cookie.
	// Stage a matching code without redeeming it or reflecting query data.
	if q, e := url.ParseQuery(r.URL.RawQuery); e == nil && len(q["state"]) == 1 && len(q["code"]) == 1 && s.oneDrive != nil && !q.Has("error") {
		_ = s.oneDrive.Stage(q.Get("state"), q.Get("code"))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	_, _ = w.Write([]byte("<!doctype html><html lang=zh><meta charset=utf-8><title>Happy · OneDrive</title><p>请关闭此页，回到 Happy 完成连接。<p>Close this tab and return to Happy to finish connecting.</html>"))
}

func (s *Server) oneDriveManagement(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if !s.requireTLS || r.TLS == nil || p.Role != "owner" || p.Scoped || p.Session == "" || s.gateway.AuthenticationMode() != "local-account" {
		problem(w, 403, "onedrive_owner_required")
		return
	}
	if len(r.Header.Values("X-Happy-Session")) != 1 {
		problem(w, 401, "unauthorized")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		problem(w, 400, "invalid_input")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == "/api/onedrive/status" {
		if r.Method != http.MethodGet || r.ContentLength != 0 {
			problem(w, 405, "method")
			return
		}
		st := onedrive.ConnectionStatus{}
		if s.oneDrive != nil {
			st = s.oneDrive.Status(p.Actor, p.Session)
		}
		write(w, 200, struct {
			Available bool `json:"available"`
			onedrive.ConnectionStatus
		}{s.oneDrive != nil, st})
		return
	}
	if s.oneDrive == nil {
		problem(w, 404, "onedrive_unavailable")
		return
	}
	if r.Method != http.MethodPost {
		problem(w, 405, "method")
		return
	}
	var input struct {
		ItemID  string               `json:"itemId"`
		Entries *[]onedrive.Entry    `json:"entries"`
		Review  *onedrive.ReadReview `json:"review"`
		Entry   *onedrive.Entry      `json:"entry"`
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 {
		problem(w, 415, "content_type")
		return
	}
	limit := int64(2048)
	if r.URL.Path == "/api/onedrive/export" {
		limit = 16 << 10
	}
	if !decodeLimit(w, r, &input, limit) {
		return
	}
	reviewedDownload := r.URL.Path == "/api/onedrive/download-reviewed"
	if reviewedDownload {
		if st := s.runningBuildAuthority(r, p); st != http.StatusOK {
			problem(w, st, "cloud_storage_owner_required")
			return
		}
		if input.ItemID != "" || input.Review == nil || input.Entry == nil || !input.Review.Valid() || !onedrive.ValidImportEntry(*input.Entry) {
			problem(w, 400, "invalid_input")
			return
		}
	} else if input.Review != nil || input.Entry != nil {
		problem(w, 400, "invalid_input")
		return
	}
	if (r.URL.Path == "/api/onedrive/export") != (input.Entries != nil) {
		problem(w, 400, "invalid_input")
		return
	}
	if input.ItemID != "" && r.URL.Path != "/api/onedrive/list" && r.URL.Path != "/api/onedrive/download" && r.URL.Path != "/api/onedrive/narrow" && r.URL.Path != "/api/onedrive/export" {
		problem(w, 400, "invalid_input")
		return
	}
	if r.URL.Path != "/api/onedrive/disconnect" {
		select {
		case s.oneDriveControls <- struct{}{}:
			defer func() { <-s.oneDriveControls }()
		default:
			problem(w, 429, "onedrive_busy")
			return
		}
	}
	var err error
	switch r.URL.Path {
	case "/api/onedrive/connect":
		var link string
		link, err = s.oneDrive.Begin(p.Actor, p.Session)
		if err == nil {
			write(w, 200, map[string]string{"authorizationUrl": link})
		}
	case "/api/onedrive/confirm":
		err = s.oneDrive.Confirm(r.Context(), p.Actor, p.Session)
		if err == nil {
			write(w, 200, s.oneDrive.Status(p.Actor, p.Session))
		}
	case "/api/onedrive/disconnect":
		err = s.oneDrive.Disconnect(p.Actor)
		if err == nil && (!s.stopStorageSchedule(r.Context(), p.Session, "onedrive") || !s.stopStorageSchedule(r.Context(), p.Session, oneDrivePairSchedule)) {
			err = onedrive.ErrConnectionBusy
		}
		if err == nil {
			write(w, 200, s.oneDrive.Status(p.Actor, p.Session))
		}
	case "/api/onedrive/narrow":
		err = s.oneDrive.NarrowFolder(r.Context(), p.Actor, input.ItemID)
		if err == nil {
			write(w, 200, s.oneDrive.Status(p.Actor, p.Session))
		}
	case "/api/onedrive/list":
		var list []onedrive.Entry
		var review onedrive.ReadReview
		session := ""
		if s.trackedSessionMatches(r, p) {
			session = p.Session
		}
		list, review, err = s.oneDrive.ListWithReadReview(r.Context(), p.Actor, session, input.ItemID)
		if err == nil {
			if session != "" {
				w.Header().Set("X-Happy-OneDrive-Folder", review.Folder)
				w.Header().Set("X-Happy-OneDrive-Read-Revision", review.Revision)
			}
			write(w, 200, map[string]any{"entries": list})
		}
	case "/api/onedrive/export":
		var archive cloudstorage.BrowserArchive
		archive, err = s.oneDrive.ExportFolder(r.Context(), p.Actor, input.ItemID, *input.Entries)
		if err == nil {
			w.Header().Set("Content-Disposition", "attachment; filename=Happy-OneDrive.zip")
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Length", strconv.Itoa(len(archive.Data)))
			w.Header().Set("X-Happy-SHA256", archive.SHA256)
			w.WriteHeader(200)
			_, _ = w.Write(archive.Data)
		}
	case "/api/onedrive/download", "/api/onedrive/download-reviewed":
		var file onedrive.Download
		if reviewedDownload {
			file, err = s.oneDrive.DownloadReviewed(r.Context(), p.Actor, p.Session, *input.Review, *input.Entry)
		} else {
			file, err = s.oneDrive.Download(r.Context(), p.Actor, input.ItemID)
		}
		if err == nil {
			if reviewedDownload {
				defer clear(file.Bytes)
				if st := s.runningBuildAuthority(r, p); st != http.StatusOK {
					problem(w, st, "cloud_storage_owner_required")
					return
				}
				if r.Context().Err() != nil {
					return
				}
				sum := sha256.Sum256(file.Bytes)
				w.Header().Set("X-Happy-SHA256", hex.EncodeToString(sum[:]))
				w.Header().Set("Cache-Control", "no-store")
			}
			writeOneDriveDownload(w, file)
		}
	}
	if err == nil {
		return
	}
	switch {
	case errors.Is(err, onedrive.ErrOutsideFolder):
		problem(w, 404, "onedrive_item_unavailable")
	case errors.Is(err, onedrive.ErrDisconnected):
		problem(w, 409, "onedrive_disconnected")
	case errors.Is(err, onedrive.ErrConnectionBusy):
		problem(w, 409, "onedrive_busy")
	case errors.Is(err, onedrive.ErrConsent):
		problem(w, 409, "onedrive_consent")
	case errors.Is(err, onedrive.ErrChanged):
		problem(w, 409, "onedrive_file_changed")
	case errors.Is(err, onedrive.ErrLimit):
		problem(w, 413, "onedrive_read_limit")
	default:
		problem(w, 502, "onedrive_provider")
	}
}

func writeOneDriveDownload(w http.ResponseWriter, file onedrive.Download) {
	filename := strings.TrimSpace(strings.Map(func(c rune) rune {
		if c < 32 || c == 127 || c == '/' || c == '\\' {
			return '_'
		}
		return c
	}, file.Name))
	if filename == "" || filename == "." || filename == ".." {
		filename = "download"
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(file.Bytes)))
	w.WriteHeader(200)
	_, _ = w.Write(file.Bytes)
}
