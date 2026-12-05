package server

import (
	"context"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

func dockerProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "closed":
		status = 401
	case "forbidden":
		status = 403
	case "plan_missing":
		status = 404
	case "docker_invalid", "invalid_key":
		status = 400
	case "capacity":
		status = 429
	case "approval_binding", "idempotency_conflict", "docker_conflict":
		status = 409
	case "outcome_unknown", "recovery_required", "docker_recovery_required":
		status = 503
	default:
		code = "docker_unavailable"
		status = 503
	}
	dlnaProblem(w, status, code)
}

// The browser supplies only opaque operator-configured target handles. TLS
// endpoint, client keys, container/image IDs and security digests are not inputs.
func (s *Server) dockerManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	if r.TLS == nil || r.Host != s.host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		dlnaProblem(w, 403, "docker_transport_denied")
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || len(r.Header.Values("Range")) > 0 || len(r.Header.Values("Content-Range")) > 0 {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	switch r.URL.Path {
	case "/api/docker/status", "/api/docker/inspect", "/api/docker/stats", "/api/docker/preview", "/api/docker/execute", "/api/docker/cancel", "/api/docker/receipt":
	default:
		dlnaProblem(w, 404, "not_found")
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		dlnaProblem(w, 405, "method")
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		dlnaProblem(w, 401, "unauthorized")
		return
	}
	if values := r.Header.Values("X-Happy-Owner"); len(values) != 1 || values[0] != s.ownerStamp(p) {
		dlnaProblem(w, 403, "owner_denied")
		return
	}
	select {
	case s.dockerControls <- struct{}{}:
		defer func() { <-s.dockerControls }()
	default:
		dlnaProblem(w, 429, "docker_busy")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		dlnaProblem(w, 415, "content_type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(8 * time.Second))
	_ = control.SetWriteDeadline(time.Now().Add(9 * time.Second))
	defer func() { _ = control.SetReadDeadline(time.Time{}); _ = control.SetWriteDeadline(time.Time{}) }()
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	defer clear(raw)
	var limit *http.MaxBytesError
	if errors.As(e, &limit) {
		dlnaProblem(w, 413, "invalid_input")
		return
	}
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) > 0 || ctx.Err() != nil {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	var value any
	switch r.URL.Path {
	case "/api/docker/status":
		var command struct{}
		if dlnaCommand(raw, nil, nil, &command) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.DockerStatus(p)
	case "/api/docker/inspect", "/api/docker/stats":
		var v struct{ Target string }
		keys := []string{"target"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		if r.URL.Path == "/api/docker/stats" {
			value, e = s.gateway.SampleDockerResources(ctx, p, v.Target)
		} else {
			value, e = s.gateway.InspectDocker(ctx, p, v.Target)
		}
	case "/api/docker/preview":
		var v core.DockerDraft
		keys := []string{"operation", "target", "version"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewDocker(ctx, p, v)
	case "/api/docker/execute":
		var v struct {
			PlanID, Digest, Key string
			Confirm             bool
		}
		keys := []string{"planId", "digest", "key", "confirm"}
		if dlnaCommand(raw, keys, keys, &v) != nil || !v.Confirm {
			dlnaProblem(w, 400, "confirmation_required")
			return
		}
		var job core.Job
		job, e = s.gateway.ExecuteDocker(ctx, p, v.PlanID, v.Digest, v.Key)
		value = job
		if e != nil && job.ID != "" && job.Status == "unknown" {
			dlnaJSON(w, 200, job)
			return
		}
	case "/api/docker/cancel":
		var v struct{ PlanID string }
		keys := []string{"planId"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelDocker(p, v.PlanID)
		value = map[string]bool{"cancelled": e == nil}
	case "/api/docker/receipt":
		var v struct{ PlanID, Digest string }
		keys := []string{"planId", "digest"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.DockerReceipt(p, v.PlanID, v.Digest)
	}
	if e != nil {
		dockerProblem(w, e)
		return
	}
	dlnaJSON(w, 200, value)
}
