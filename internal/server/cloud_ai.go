package server

import (
	"context"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
)

const cloudAssistantPrefix = "/api/assistant/cloud/"

func (s *Server) cloudAI(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || (len(site) == 1 && site[0] != "same-origin" && site[0] != "none") {
		problem(w, 403, "forbidden")
		return
	}
	if r.URL.Path == cloudAssistantPrefix+"descriptor" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			problem(w, 400, "invalid_input")
			return
		}
		v, err := s.gateway.CloudAICapability(p)
		if err != nil {
			cloudAIProblem(w, err)
			return
		}
		write(w, 200, v)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != s.origin {
		problem(w, 403, "origin_denied")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Trailer")) != 0 {
		problem(w, 415, "content_type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(8 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
	defer clear(raw)
	if err != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	if ctx.Err() != nil {
		problem(w, 408, "cloudai_request_expired")
		return
	}
	var value any
	status := 200
	switch r.URL.Path {
	case cloudAssistantPrefix + "preview":
		var v struct {
			Prompt string `json:"prompt"`
		}
		if !localAIJSON(raw, []string{"prompt"}, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		value, err = s.gateway.PreviewCloudAI(p, v.Prompt)
	case cloudAssistantPrefix + "execute":
		var v struct {
			ReviewID string `json:"reviewId"`
			Provider string `json:"provider"`
			Consent  string `json:"consent"`
			Confirm  bool   `json:"confirm"`
		}
		if !localAIJSON(raw, []string{"reviewId", "provider", "consent", "confirm"}, &v) || !v.Confirm {
			problem(w, 400, "invalid_input")
			return
		}
		value, err = s.gateway.ConfirmCloudAI(ctx, p, v.ReviewID, v.Provider, v.Consent)
		status = 202
	case cloudAssistantPrefix + "result", cloudAssistantPrefix + "cancel":
		var v struct {
			ReviewID string `json:"reviewId"`
		}
		if !localAIJSON(raw, []string{"reviewId"}, &v) || len(v.ReviewID) == 0 || len(v.ReviewID) > 128 {
			problem(w, 400, "invalid_input")
			return
		}
		if r.URL.Path == cloudAssistantPrefix+"result" {
			value, err = s.gateway.CloudAIResult(p, v.ReviewID)
		} else {
			value, err = s.gateway.CancelCloudAI(p, v.ReviewID)
		}
	default:
		problem(w, 404, "not_found")
		return
	}
	if err != nil {
		cloudAIProblem(w, err)
		return
	}
	if ctx.Err() != nil {
		problem(w, 408, "cloudai_request_expired")
		return
	}
	if err = s.gateway.CheckPrincipal(p); err != nil {
		cloudAIProblem(w, err)
		return
	}
	write(w, status, value)
}

// Only fixed policy codes may cross the wire; provider errors are not exposed.
func cloudAIProblem(w http.ResponseWriter, err error) {
	switch code := err.Error(); code {
	case "invalid_input":
		problem(w, 400, code)
	case "unauthorized":
		problem(w, 401, code)
	case "forbidden":
		problem(w, 403, code)
	case "plan_missing":
		problem(w, 404, code)
	case "approval_consumed":
		problem(w, 409, code)
	case "cloudai_request_expired":
		problem(w, 408, code)
	case "cloudai_busy", "cloudai_capacity", "rate_limited":
		problem(w, 429, code)
	case "cloudai_unavailable":
		problem(w, 503, code)
	default:
		problem(w, 403, "forbidden")
	}
}
