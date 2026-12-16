package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const webdavControlLimit = 4096

var webdavPlanID = regexp.MustCompile(`^[a-f0-9]{48}$`)

type webdavInitializeInput struct {
	Version  uint64                   `json:"version"`
	Service  string                   `json:"service"`
	Users    []string                 `json:"users"`
	ReadOnly []core.WebDAVReaderAlias `json:"readOnly,omitempty"`
}
type webdavReaderGrantInput struct {
	Version    uint64                 `json:"version"`
	Service    string                 `json:"service"`
	ResourceID string                 `json:"resourceId"`
	Reader     core.WebDAVReaderAlias `json:"reader"`
}
type webdavReaderExecuteInput struct {
	PlanID  string `json:"planId"`
	Digest  string `json:"digest"`
	Key     string `json:"key"`
	Confirm bool   `json:"confirm"`
}
type webdavExecuteInput struct {
	PlanID  string `json:"planId"`
	Key     string `json:"key"`
	Confirm bool   `json:"confirm"`
}
type webdavPlanInput struct {
	PlanID string `json:"planId"`
}

// All WebDAV management controls are bounded same-origin POSTs. This namespace
// never serves the DAV protocol or accepts OS paths or business passwords.
func (s *Server) serveWebDAVManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	refuse := func(status int, code string) { fileServerProblem(w, status, code) }
	select {
	case s.webdavControls <- struct{}{}:
		defer func() { <-s.webdavControls }()
	default:
		refuse(429, "webdav_busy")
		return
	}
	if r.Host != s.host {
		refuse(403, "host_denied")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		refuse(400, "webdav_invalid")
		return
	}
	switch r.URL.Path {
	case "/api/webdav/resources", "/api/webdav/initialize/preview", "/api/webdav/initialize/execute", "/api/webdav/initialize/cancel", "/api/webdav/initialize/receipt",
		"/api/webdav/reader/preview", "/api/webdav/reader/execute":
	default:
		refuse(404, "webdav_not_found")
		return
	}
	if r.Method != "POST" {
		refuse(405, "webdav_method")
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
		refuse(403, "origin_denied")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		refuse(403, "webdav_forbidden")
		return
	}
	if fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range") {
		refuse(416, "webdav_range")
		return
	}
	if fileInitHeaderPresent(r.Header, "Content-Encoding") {
		refuse(415, "webdav_media")
		return
	}
	if fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 {
		refuse(400, "webdav_invalid")
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
		refuse(415, "webdav_media")
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok {
		refuse(401, "unauthorized")
		return
	}
	if p.Role != "owner" || p.Scoped {
		refuse(403, "webdav_forbidden")
		return
	}
	bound := time.Now().Add(5 * time.Second)
	if d, ok := r.Context().Deadline(); ok && d.Before(bound) {
		bound = d
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(bound) != nil || rc.SetWriteDeadline(bound) != nil {
		refuse(503, "webdav_transport_unavailable")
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
	if r.ContentLength > webdavControlLimit {
		refuse(413, "webdav_size")
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, webdavControlLimit+1))
	defer clear(raw)
	if len(raw) > webdavControlLimit {
		refuse(413, "webdav_size")
		return
	}
	if e != nil || ctx.Err() != nil || len(r.Trailer) != 0 {
		refuse(400, "webdav_invalid")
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
	case "/api/webdav/resources":
		var v struct{}
		if !decodeWebDAVControl(raw, &v) {
			refuse(400, "webdav_invalid")
			return
		}
		value, e = s.gateway.ListWebDAVResources(p)
	case "/api/webdav/initialize/preview":
		var v webdavInitializeInput
		if !decodeWebDAVControl(raw, &v) || v.Version > 9007199254740991 || v.Users == nil {
			refuse(400, "webdav_invalid")
			return
		}
		value, e = s.gateway.PreviewWebDAVInitializationWithReaders(p, v.Service, v.Version, v.Users, v.ReadOnly)
	case "/api/webdav/reader/preview":
		var v webdavReaderGrantInput
		if !decodeWebDAVControl(raw, &v) || v.Version > 9007199254740991 {
			refuse(400, "webdav_invalid")
			return
		}
		value, e = s.gateway.PreviewWebDAVReaderGrant(p, v.ResourceID, v.Service, v.Version, v.Reader)
	case "/api/webdav/reader/execute":
		var v webdavReaderExecuteInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "webdav_invalid")
			return
		}
		if !v.Confirm {
			refuse(400, "confirmation_required")
			return
		}
		value, e = s.gateway.ExecuteWebDAVReaderGrant(p, v.PlanID, v.Digest, v.Key)
	case "/api/webdav/initialize/execute":
		var v webdavExecuteInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "webdav_invalid")
			return
		}
		if !v.Confirm {
			refuse(400, "confirmation_required")
			return
		}
		value, e = s.gateway.ExecuteWebDAVInitialization(p, v.PlanID, v.Key)
	case "/api/webdav/initialize/cancel", "/api/webdav/initialize/receipt":
		var v webdavPlanInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			refuse(400, "webdav_invalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			e = s.gateway.CancelWebDAVInitialization(p, v.PlanID)
			value = map[string]bool{"cancelled": e == nil}
		} else {
			value, e = s.gateway.WebDAVInitializationReceipt(p, v.PlanID)
		}
	}
	if e != nil {
		webdavManagementProblem(w, e)
		return
	}
	fileServerJSON(w, 200, value)
}
func (s *Server) webdavManagementPrincipal(r *http.Request) (core.Principal, bool) {
	p, ok := s.filePrincipal(r)
	if !ok {
		return core.Principal{}, false
	}
	owner := r.Header.Values("X-Happy-Owner")
	return p, len(owner) == 1 && owner[0] != "" && subtle.ConstantTimeCompare([]byte(owner[0]), []byte(s.ownerStamp(p))) == 1
}
func decodeWebDAVControl(raw []byte, out any) bool {
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return false
	}
	typ := reflect.TypeOf(out).Elem()
	if !exactFrontendValue(raw, typ, 0) {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	if typ == reflect.TypeFor[webdavInitializeInput]() {
		if fields["version"] == nil || fields["service"] == nil || fields["users"] == nil {
			return false
		}
	} else if len(fields) != typ.NumField() {
		return false
	}
	for _, v := range fields {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return json.Unmarshal(raw, out) == nil
}
func webdavManagementProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "identity_uninitialized", "closed":
		status = 401
		code = "unauthorized"
	case "forbidden":
		status = 403
		code = "webdav_forbidden"
	case "webdav_invalid", "webdav_subject_invalid":
		status = 400
	case "webdav_not_found":
		status = 404
	case "webdav_busy", "storage_limit":
		status = 429
	case "webdav_storage_uncertain", "webdav_initialization_unconfirmed", "webdav_resource_unavailable":
		status = 503
	case "webdav_conflict", "config_conflict", "identity_conflict", "webdav_reader_requires_stop":
	default:
		status = 503
		code = "webdav_resource_unavailable"
	}
	fileServerProblem(w, status, code)
}
