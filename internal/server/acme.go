package server

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"sort"
	"time"
	"unicode/utf8"
)

type ACMEHTTPStatus struct {
	State         core.ACMEStatus `json:"state"`
	Installations []string        `json:"installations"`
}

// Trusted server construction only: no management request can construct or
// replace this catalog. Capabilities and their borrowed vaults remain owned by
// the native caller; invalid construction does not close caller resources.
func NewWithOriginAndACME(g *core.Gateway, token, origin string, assets fs.FS, caps []*core.ACMEInstallation) (*Server, error) {
	if len(caps) > 8 {
		return nil, errors.New("acme_native_installation_invalid")
	}
	catalog := map[string]*core.ACMEInstallation{}
	for _, cap := range caps {
		id := cap.NativeID()
		if id == "" || catalog[id] != nil {
			return nil, errors.New("acme_native_installation_invalid")
		}
		catalog[id] = cap
	}
	s, e := NewWithOrigin(g, token, origin, assets)
	if e != nil {
		return nil, e
	}
	s.acmeInstallations = catalog
	return s, nil
}
func acmeHTTPProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "closed":
		status = 401
	case "forbidden":
		status = 403
	case "acme_draft_invalid":
		status = 400
	case "capacity":
		status = 429
	case "acme_cancelled":
		status = 409
	case "acme_unavailable", "acme_source_invalid", "acme_installation_invalid", "acme_certificate_conflict":
		status = 409
	default:
		code = "acme_unavailable"
		status = 503
	}
	dlnaProblem(w, status, code)
}
func (s *Server) acmeHTTPStatus(p core.Principal) (ACMEHTTPStatus, error) {
	state, e := s.gateway.ACMEStatus(p)
	if e != nil {
		return ACMEHTTPStatus{}, e
	}
	out := ACMEHTTPStatus{State: state, Installations: []string{}}
	for _, cap := range s.acmeInstallations {
		id, e := s.gateway.ACMEInstallationCandidate(p, cap)
		if e != nil {
			switch e.Error() {
			case "forbidden", "acme_unavailable", "acme_source_invalid":
				continue
			default:
				return ACMEHTTPStatus{}, e
			}
		}
		out.Installations = append(out.Installations, id)
	}
	sort.Strings(out.Installations)
	return out, nil
}
func (s *Server) acmeManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	if r.TLS == nil || r.Host != s.host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		dlnaProblem(w, 403, "acme_transport_denied")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawQuery != "" || r.URL.RawPath != "" || len(r.Header.Values("Range")) > 0 || len(r.Header.Values("Content-Range")) > 0 {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	switch r.URL.Path {
	case "/api/acme/status", "/api/acme/install", "/api/acme/preview":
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
	if v := r.Header.Values("X-Happy-Owner"); len(v) != 1 || v[0] != s.ownerStamp(p) {
		dlnaProblem(w, 403, "owner_denied")
		return
	}
	if _, e := s.gateway.ACMEStatus(p); e != nil {
		acmeHTTPProblem(w, e)
		return
	}
	select {
	case s.acmeControls <- struct{}{}:
		defer func() { <-s.acmeControls }()
	default:
		dlnaProblem(w, 429, "acme_busy")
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
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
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
	case "/api/acme/status":
		var v struct{}
		if dlnaCommand(raw, nil, nil, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.acmeHTTPStatus(p)
	case "/api/acme/install":
		var v struct {
			Installation string `json:"installation"`
			Confirm      bool   `json:"confirm"`
		}
		keys := []string{"installation", "confirm"}
		if dlnaCommand(raw, keys, keys, &v) != nil || !v.Confirm {
			dlnaProblem(w, 400, "confirmation_required")
			return
		}
		cap := s.acmeInstallations[v.Installation]
		if cap == nil {
			dlnaProblem(w, 404, "not_found")
			return
		}
		// Do not let this route reveal whether another owner's opaque ID exists.
		if _, e = s.gateway.ACMEInstallationCandidate(p, cap); e != nil {
			if e.Error() == "forbidden" {
				dlnaProblem(w, 404, "not_found")
			} else {
				acmeHTTPProblem(w, e)
			}
			return
		}
		if e = s.gateway.InstallACME(p, cap); e == nil {
			value, e = s.acmeHTTPStatus(p)
		}
	case "/api/acme/preview":
		var v core.ACMEDraft
		keys := []string{"operation", "installation", "account", "sourceService", "leafId", "certificateName", "names", "version", "previousFingerprint", "acceptTerms"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewACME(ctx, p, v)
	}
	if e != nil {
		acmeHTTPProblem(w, e)
		return
	}
	encoded, e := jsonMarshalACME(value)
	if e != nil {
		dlnaProblem(w, 503, "acme_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(encoded)
}

func jsonMarshalACME(v any) ([]byte, error) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 32<<10 {
		return nil, errors.New("acme_response_invalid")
	}
	return raw, nil
}
