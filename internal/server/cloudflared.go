package server

import (
	"context"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"strings"
	"time"
)

const cloudflaredControlLimit = 4096

// Same-origin typed management. Native paths/credentials never enter this
// namespace. Live operations additionally require native HTTPS and issued owner.
func (s *Server) serveCloudflaredManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	refuse := func(status int, code string) { fileServerProblem(w, status, code) }
	select {
	case s.cloudflaredControls <- struct{}{}:
		defer func() { <-s.cloudflaredControls }()
	default:
		refuse(429, "cloudflared_busy")
		return
	}
	if r.Host != s.host {
		refuse(403, "host_denied")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		refuse(400, "cloudflared_invalid")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/cloudflared/live/") && (r.TLS == nil || !strings.HasPrefix(s.origin, "https://")) {
		refuse(403, "cloudflared_https_required")
		return
	}
	switch r.URL.Path {
	case "/api/cloudflared/live/preview", "/api/cloudflared/live/execute", "/api/cloudflared/live/cancel", "/api/cloudflared/live/receipt", "/api/cloudflared/status", "/api/cloudflared/prepare/preview", "/api/cloudflared/prepare/execute", "/api/cloudflared/prepare/cancel", "/api/cloudflared/prepare/receipt":
	default:
		refuse(404, "cloudflared_not_found")
		return
	}
	if r.Method != "POST" {
		refuse(405, "cloudflared_method")
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
		refuse(403, "origin_denied")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		refuse(403, "cloudflared_forbidden")
		return
	}
	if fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range") {
		refuse(416, "cloudflared_range")
		return
	}
	if fileInitHeaderPresent(r.Header, "Content-Encoding") {
		refuse(415, "cloudflared_media")
		return
	}
	if fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 {
		refuse(400, "cloudflared_invalid")
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
		refuse(415, "cloudflared_media")
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok {
		refuse(401, "unauthorized")
		return
	}
	if p.Role != "owner" || p.Scoped {
		refuse(403, "cloudflared_forbidden")
		return
	}
	bound := time.Now().Add(8 * time.Second)
	if d, ok := r.Context().Deadline(); ok && d.Before(bound) {
		bound = d
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(bound) != nil || rc.SetWriteDeadline(bound) != nil {
		refuse(503, "cloudflared_transport_unavailable")
		return
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetReadDeadline(time.Now())
		_ = rc.SetWriteDeadline(time.Now())
		_ = r.Body.Close()
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
	}()
	if r.ContentLength > cloudflaredControlLimit {
		refuse(413, "cloudflared_size")
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, cloudflaredControlLimit+1))
	defer clear(raw)
	if len(raw) > cloudflaredControlLimit {
		refuse(413, "cloudflared_size")
		return
	}
	if e != nil || ctx.Err() != nil || len(r.Trailer) != 0 {
		refuse(400, "cloudflared_invalid")
		return
	}
	// Recheck transport authority after a possibly slow body, before typed admission.
	p, ok = s.webdavManagementPrincipal(r)
	if !ok {
		refuse(401, "unauthorized")
		return
	}

	var value any
	switch r.URL.Path {
	case "/api/cloudflared/live/preview":
		var v core.CloudflaredLiveDraft
		if !decodeWebDAVControl(raw, &v) || v.ConfigVersion > 9007199254740991 {
			refuse(400, "cloudflared_invalid")
			return
		}
		value, e = s.gateway.PreviewCloudflaredLive(p, v)
	case "/api/cloudflared/live/execute":
		var v webdavExecuteInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "cloudflared_invalid")
			return
		}
		if !v.Confirm {
			refuse(400, "confirmation_required")
			return
		}
		value, e = s.gateway.ExecuteCloudflaredLive(ctx, p, v.PlanID, v.Key)
	case "/api/cloudflared/live/cancel", "/api/cloudflared/live/receipt":
		var v webdavPlanInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "cloudflared_invalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			e = s.gateway.CancelCloudflaredLive(p, v.PlanID)
			value = map[string]bool{"cancelled": e == nil}
		} else {
			value, e = s.gateway.CloudflaredLiveReceipt(p, v.PlanID)
		}
	case "/api/cloudflared/status":
		var v struct{}
		if !decodeWebDAVControl(raw, &v) {
			refuse(400, "cloudflared_invalid")
			return
		}
		value, e = s.gateway.CloudflaredStatus(p)
	case "/api/cloudflared/prepare/preview":
		var v core.CloudflaredDraft
		if !decodeWebDAVControl(raw, &v) || v.Version > 9007199254740991 {
			refuse(400, "cloudflared_invalid")
			return
		}
		value, e = s.gateway.PreviewCloudflaredPreparation(ctx, p, v)
	case "/api/cloudflared/prepare/execute":
		var v webdavExecuteInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "cloudflared_invalid")
			return
		}
		if !v.Confirm {
			refuse(400, "confirmation_required")
			return
		}
		value, e = s.gateway.ExecuteCloudflaredPreparation(ctx, p, v.PlanID, v.Key)
	case "/api/cloudflared/prepare/cancel", "/api/cloudflared/prepare/receipt":
		var v webdavPlanInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "cloudflared_invalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			e = s.gateway.CancelCloudflaredPreparation(p, v.PlanID)
			value = map[string]bool{"cancelled": e == nil}
		} else {
			value, e = s.gateway.CloudflaredReceipt(p, v.PlanID)
		}
	}
	if e != nil {
		cloudflaredManagementProblem(w, e)
		return
	}
	fileServerJSON(w, 200, value)
}
func cloudflaredManagementProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "identity_uninitialized", "closed":
		status = 401
		code = "unauthorized"
	case "forbidden", "cloudflared_forbidden":
		status = 403
		code = "cloudflared_forbidden"
	case "cloudflared_invalid", "cloudflared_source_invalid":
		status = 400
	case "cloudflared_not_found":
		status = 404
	case "cloudflared_busy", "cloudflared_limit":
		status = 429
	case "cloudflared_conflict":
	case "cloudflared_storage_uncertain", "cloudflared_validation_unavailable", "cloudflared_credentials_unavailable", "cloudflared_cancelled", "cloudflared_unavailable", "cloudflared_live_unavailable":
		status = 503
	default:
		status = 503
		code = "cloudflared_unavailable"
	}
	fileServerProblem(w, status, code)
}
