package server

import (
	"context"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

// A private transport-only seam. Production always supplies s.gateway, never
// an operator-supplied implementation or alternate network origin.
type cloudflareDNSAPI interface {
	CheckCloudflareDNSOwner(core.Principal) error
	CloudflareDNSDescriptor(core.Principal) (core.CloudflareDNSCapability, error)
	PreviewCloudflareDNS(context.Context, core.Principal, string, bool) (core.CloudflareDNSReview, error)
	ExecuteCloudflareDNS(context.Context, core.Principal, string, string, string) (core.Job, error)
	CloudflareDNSReceipt(core.Principal, string, string) (core.Job, error)
	ReadCurrentCloudflareDNS(context.Context, core.Principal, string, bool) (core.CloudflareDNSReadCurrent, error)
}

func (s *Server) cloudflareDNS(w http.ResponseWriter, r *http.Request, p core.Principal) {
	serveCloudflareDNS(w, r, p, s.origin, s.gateway)
}
func cloudflareDNSError(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 503
	switch code {
	case "unauthorized":
		status = 401
	case "forbidden":
		status = 403
	case "invalid_input", "invalid_key", "cloudflare_dns_invalid", "cloudflare_dns_receipt_missing", "cloudflare_dns_readback_unavailable", "service_missing", "plan_missing":
		status = 400
	case "outcome_unknown", "approval_binding", "approval_stale", "approval_expired", "approval_consumed", "config_conflict", "identity_conflict", "idempotency_conflict", "cloudflare_dns_target_conflict", "cloudflare_dns_unknown_fenced", "ddns_noop":
		status = 409
	case "cloudflare_dns_request_expired", "cancelled", "canceled", "deadline_exceeded":
		status = 408
	case "recovery_required", "closed", "cloudflare_dns_unavailable", "cloudflare_dns_read_failed", "cloudflare_dns_busy", "capacity", "storage_limit", "write_blocked":
		status = 503
	default:
		code = "cloudflare_dns_unavailable"
	}
	problem(w, status, code)
}
func serveCloudflareDNS(w http.ResponseWriter, r *http.Request, p core.Principal, origin string, g cloudflareDNSAPI) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	// Authenticate/track session in ServeHTTP, then issued unscoped owner before any body read.
	if e := g.CheckCloudflareDNSOwner(p); e != nil {
		cloudflareDNSError(w, e)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || (len(site) == 1 && site[0] != "same-origin" && site[0] != "none") {
		problem(w, 403, "forbidden")
		return
	}
	if r.URL.Path == "/api/ddns/cloudflare/descriptor" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
			problem(w, 400, "invalid_input")
			return
		}
		v, e := g.CloudflareDNSDescriptor(p)
		if e != nil {
			cloudflareDNSError(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin {
		problem(w, 403, "origin_denied")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Trailer")) != 0 {
		problem(w, 415, "content_type")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	// Decoder enforces exact keys, duplicate/null/Unicode and Go scalar types.
	status := 200
	var out any
	switch r.URL.Path {
	case "/api/ddns/cloudflare/preview":
		var v struct {
			Name        string `json:"name"`
			ReadConsent bool   `json:"readConsent"`
		}
		if !localAIJSON(raw, []string{"name", "readConsent"}, &v) || !v.ReadConsent || v.Name == "" {
			problem(w, 400, "invalid_input")
			return
		}
		out, e = g.PreviewCloudflareDNS(r.Context(), p, v.Name, v.ReadConsent)
	case "/api/ddns/cloudflare/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm string `json:"confirm"`
		}
		if !localAIJSON(raw, []string{"planId", "key", "confirm"}, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		var job core.Job
		job, e = g.ExecuteCloudflareDNS(r.Context(), p, v.PlanID, v.Key, v.Confirm)
		out = struct {
			Job core.Job `json:"job"`
		}{job}
		status = 202
	case "/api/ddns/cloudflare/receipt":
		var v struct {
			PlanID string `json:"planId"`
			Key    string `json:"key"`
		}
		if !localAIJSON(raw, []string{"planId", "key"}, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		var job core.Job
		job, e = g.CloudflareDNSReceipt(p, v.PlanID, v.Key)
		out = struct {
			Job core.Job `json:"job"`
		}{job}
	case "/api/ddns/cloudflare/read-current":
		var v struct {
			JobID       string `json:"jobId"`
			ReadConsent bool   `json:"readConsent"`
		}
		if !localAIJSON(raw, []string{"jobId", "readConsent"}, &v) || !v.ReadConsent {
			problem(w, 400, "invalid_input")
			return
		}
		out, e = g.ReadCurrentCloudflareDNS(r.Context(), p, v.JobID, v.ReadConsent)
	default:
		problem(w, 404, "not_found")
		return
	}
	if e != nil {
		cloudflareDNSError(w, e)
		return
	}
	write(w, status, out)
}
