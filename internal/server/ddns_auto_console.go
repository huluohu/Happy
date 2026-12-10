package server

import (
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
)

func (s *Server) ddnsReadOnlyCheck(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	if e := s.gateway.CheckDDNSConsoleOwner(p); e != nil {
		cloudflareDNSError(w, e)
		return
	}
	if r.Method != "POST" {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != s.origin {
		problem(w, 403, "origin_denied")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || len(site) == 1 && site[0] != "same-origin" && site[0] != "none" {
		problem(w, 403, "forbidden")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Trailer")) != 0 {
		problem(w, 415, "content_type")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	var out any
	switch r.URL.Path {
	case "/api/ddns/read-check/prepare", "/api/ddns/read-check/status":
		var in struct {
			Name string `json:"name"`
		}
		if !localAIJSON(raw, []string{"name"}, &in) || in.Name == "" || len(in.Name) > 48 {
			problem(w, 400, "invalid_input")
			return
		}
		if r.URL.Path == "/api/ddns/read-check/prepare" {
			out, err = s.gateway.PrepareDDNSCheck(p, in.Name)
		} else {
			out, err = s.gateway.DDNSReadOnlyStatus(p, in.Name)
		}
	case "/api/ddns/read-check/enable":
		var in struct {
			ID      string `json:"id"`
			Confirm string `json:"confirm"`
		}
		if !localAIJSON(raw, []string{"id", "confirm"}, &in) {
			problem(w, 400, "invalid_input")
			return
		}
		out, err = s.gateway.EnableDDNSCheck(p, in.ID, in.Confirm)
	case "/api/ddns/read-check/discard-review":
		var in struct {
			Name   string `json:"name"`
			ID     string `json:"id"`
			DueUTC string `json:"dueUTC"`
		}
		if !localAIJSON(raw, []string{"name", "id", "dueUTC"}, &in) || in.Name == "" || len(in.Name) > 48 {
			problem(w, 400, "invalid_input")
			return
		}
		out, err = s.gateway.DiscardDDNSCheckReview(p, in.Name, in.ID, in.DueUTC)
	case "/api/ddns/read-check/cancel":
		var in struct {
			Name       string `json:"name"`
			ScheduleID string `json:"scheduleId"`
			DueUTC     string `json:"dueUTC"`
		}
		if !localAIJSON(raw, []string{"name", "scheduleId", "dueUTC"}, &in) || in.Name == "" || len(in.Name) > 48 {
			problem(w, 400, "invalid_input")
			return
		}
		out, err = s.gateway.CancelDDNSCheck(p, in.Name, in.ScheduleID, in.DueUTC)
	default:
		problem(w, 404, "not_found")
		return
	}
	if err != nil {
		switch err.Error() {
		case "auto_check_unavailable", "auto_check_busy", "auto_check_capacity", "auto_clock_rollback", "auto_check_too_late", "auto_check_expired", "auto_check_review_unavailable", "auto_check_review_already_enabled":
			problem(w, 409, err.Error())
		default:
			cloudflareDNSError(w, err)
		}
		return
	}
	write(w, 200, out)
}
