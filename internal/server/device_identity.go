package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"happy.local/happy/internal/core"
)

// These leases are only anonymous browser correlation. They never become a
// principal and contain no management credential. Approval cannot issue a cookie.
var deviceUTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

type deviceRequestIntent struct {
	lease    loginLease
	binding  string
	expires  time.Time
	nextPoll time.Time
}
type deviceRateWindow struct {
	start time.Time
	count int
}

func (s *Server) deviceBinding(lease loginLease) string {
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("device-browser-v1:" + s.passkeyBinding(lease)))
	return hex.EncodeToString(mac.Sum(nil))
}
func (s *Server) revokeDeviceIntentLocked(key string) {
	for id, a := range s.deviceRequests {
		if a.lease.data == nil || a.lease.data.intent == key || !time.Now().Before(a.expires) {
			s.gateway.CancelDeviceRequest(id, a.binding)
			delete(s.deviceRequests, id)
		}
	}
}
func (s *Server) deviceRate(r *http.Request, category, subject string, limit int) bool {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || net.ParseIP(host) == nil {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deviceRates == nil {
		s.deviceRates = map[string]deviceRateWindow{}
	}
	for k, v := range s.deviceRates {
		if now.Sub(v.start) >= time.Minute || now.Before(v.start) {
			delete(s.deviceRates, k)
		}
	}
	// Hash untrusted names and native peer IP. Forwarded headers are never read.
	keys := []struct {
		k string
		n int
	}{{"global", 128}, {"peer:" + host, 64}, {category + ":" + subject, limit}}
	missing := 0
	for _, key := range keys {
		sum := sha256.Sum256([]byte(key.k))
		k := hex.EncodeToString(sum[:])
		v := s.deviceRates[k]
		if v.start.IsZero() {
			missing++
			if len(s.deviceRates)+missing > 256 {
				return false
			}
			v.start = now
		}
		if v.count >= key.n {
			return false
		}
	}
	for _, key := range keys {
		sum := sha256.Sum256([]byte(key.k))
		k := hex.EncodeToString(sum[:])
		v := s.deviceRates[k]
		if v.start.IsZero() {
			v.start = now
		}
		v.count++
		s.deviceRates[k] = v
	}
	return true
}
func (s *Server) recordDeviceRequest(v core.DeviceRegistration, lease loginLease, binding string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.loginLeaseLiveLocked(lease, now) {
		return false
	}
	s.revokeDeviceIntentLocked("")
	if len(s.deviceRequests) >= 32 {
		return false
	}
	if s.deviceRequests == nil {
		s.deviceRequests = map[string]deviceRequestIntent{}
	}
	expires := v.Expires
	if end := s.loginIntents[lease.data.intent].expires; end.Before(expires) {
		expires = end
	}
	s.deviceRequests[v.RequestID] = deviceRequestIntent{lease: lease, binding: binding, expires: expires}
	return true
}
func (s *Server) deviceRequest(r *http.Request, id string, poll bool) (deviceRequestIntent, int) {
	cookies := r.CookiesNamed(loginIntentCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 64 || !webdavPlanID.MatchString(id) {
		return deviceRequestIntent{}, 401
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.deviceRequests[id]
	now := time.Now()
	if !ok || a.lease.data == nil || a.lease.data.intent != cookies[0].Value {
		return deviceRequestIntent{}, 401
	}
	if !now.Before(a.expires) || !s.loginLeaseLiveLocked(a.lease, now) {
		s.gateway.CancelDeviceRequest(id, a.binding)
		delete(s.deviceRequests, id)
		return deviceRequestIntent{}, 401
	}
	if poll {
		if now.Before(a.nextPoll) {
			return deviceRequestIntent{}, 429
		}
		a.nextPoll = now.Add(time.Second)
		s.deviceRequests[id] = a
	}
	return a, 0
}
func (s *Server) deviceProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "unauthorized", "forbidden", "identity_uninitialized", "closed":
		status = 401
		code = "unauthorized"
	case "device_request_unavailable", "device_proof_invalid":
		status = 401
		code = "device_request_unavailable"
	case "device_capacity":
		status = 429
	case "device_approval_invalid", "invalid_key":
		status = 400
	case "device_unavailable":
		status = 503
	case "outcome_unknown", "approval_binding", "idempotency_conflict", "device_page_conflict":
		status = 409
	default:
		// Do not return arbitrary implementation errors, private material or account
		// distinctions. Other known approval conflicts remain a generic conflict.
		code = "device_conflict"
	}
	fileServerProblem(w, status, code)
}

func (s *Server) serveDeviceIdentity(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	if r.TLS == nil || !strings.HasPrefix(s.origin, "https://") || r.Host != s.host {
		fileServerProblem(w, 403, "device_transport_denied")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		fileServerProblem(w, 400, "device_invalid")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != s.origin || r.Method != "GET" && len(origins) != 1 {
		fileServerProblem(w, 403, "origin_denied")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" {
		fileServerProblem(w, 403, "origin_denied")
		return
	}
	if len(r.CookiesNamed(loginIntentCookie)) > 1 {
		fileServerProblem(w, 401, "unauthorized")
		return
	}
	if r.URL.Path == "/api/device-identity/mode" {
		if r.Method != "GET" {
			fileServerProblem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 || fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		available := s.gateway.DeviceAuthorizationOrigin() == s.origin
		if available && !s.establishLoginIntent(w, r) {
			return
		}
		write(w, 200, map[string]bool{"available": available})
		return
	}
	switch r.URL.Path {
	case "/api/device-identity/request/begin", "/api/device-identity/request/register", "/api/device-identity/request/prove", "/api/device-identity/request/status", "/api/device-identity/request/cancel", "/api/device-identity/approve/preview", "/api/device-identity/revoke/preview", "/api/device-identity/execute", "/api/device-identity/cancel", "/api/device-identity/receipt", "/api/device-identity/devices":
	default:
		fileServerProblem(w, 404, "device_not_found")
		return
	}
	if r.Method != "POST" {
		fileServerProblem(w, 405, "method")
		return
	}
	if fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range") {
		fileServerProblem(w, 416, "device_range")
		return
	}
	select {
	case s.deviceControls <- struct{}{}:
		defer func() { <-s.deviceControls }()
	default:
		fileServerProblem(w, 429, "device_busy")
		return
	}
	bound := time.Now().Add(8 * time.Second)
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(bound) != nil || rc.SetWriteDeadline(bound) != nil {
		fileServerProblem(w, 503, "device_transport_unavailable")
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
	if strings.HasPrefix(r.URL.Path, "/api/device-identity/request/") {
		s.serveDeviceRequest(w, r.WithContext(ctx))
		return
	}
	p, ok := s.webdavManagementPrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped {
		fileServerProblem(w, 401, "unauthorized")
		return
	}
	if !s.deviceRate(r, "owner", s.ownerStamp(p), 32) {
		fileServerProblem(w, 429, "rate_limited")
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) || fileInitHeaderPresent(r.Header, "Content-Encoding") || fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 {
		fileServerProblem(w, 415, "content_type")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	defer clear(raw)
	if e != nil || ctx.Err() != nil || len(r.Trailer) != 0 {
		fileServerProblem(w, 400, "device_invalid")
		return
	}
	p, ok = s.webdavManagementPrincipal(r)
	if !ok || p.Role != "owner" || p.Scoped {
		fileServerProblem(w, 401, "unauthorized")
		return
	}
	var value any
	switch r.URL.Path {
	case "/api/device-identity/approve/preview":
		var v struct {
			Code      string `json:"code"`
			ExpiresAt string `json:"expiresAt"`
		}
		if !decodeWebDAVControl(raw, &v) || len(v.Code) != 14 || len(v.ExpiresAt) > 40 {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		expiry, err := time.Parse(time.RFC3339Nano, v.ExpiresAt)
		if err != nil || expiry.Location() != time.UTC || !deviceUTC.MatchString(v.ExpiresAt) {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		value, e = s.gateway.PreviewDeviceAuthorization(p, v.Code, expiry)
	case "/api/device-identity/revoke/preview":
		var v struct {
			DeviceID string `json:"deviceId"`
		}
		if !decodeWebDAVControl(raw, &v) || len(v.DeviceID) != 36 {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		value, e = s.gateway.PreviewDeviceRevocation(p, v.DeviceID)
	case "/api/device-identity/execute":
		var v webdavExecuteInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		if !v.Confirm {
			fileServerProblem(w, 400, "confirmation_required")
			return
		}
		value, e = s.gateway.ExecuteDeviceChange(p, v.PlanID, v.Key)
	case "/api/device-identity/cancel", "/api/device-identity/receipt":
		var v webdavPlanInput
		if !decodeWebDAVControl(raw, &v) || !webdavPlanID.MatchString(v.PlanID) {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			e = s.gateway.CancelDeviceChange(p, v.PlanID)
			value = map[string]bool{"cancelled": e == nil}
		} else {
			value, e = s.gateway.DeviceAuthorizationReceipt(p, v.PlanID)
		}
	case "/api/device-identity/devices":
		var v struct {
			Offset  uint64 `json:"offset"`
			Version uint64 `json:"version"`
		}
		if !decodeWebDAVControl(raw, &v) || v.Offset > 10000 || v.Version > 9007199254740991 {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		value, e = s.gateway.ReadDeviceAuthorizationsPage(p, int(v.Offset), v.Version)
	}
	if e != nil {
		s.deviceProblem(w, e)
		return
	}
	fileServerJSON(w, 200, value)
}
func (s *Server) serveDeviceRequest(w http.ResponseWriter, r *http.Request) {
	if s.gateway.DeviceAuthorizationOrigin() != s.origin {
		fileServerProblem(w, 503, "device_unavailable")
		return
	}
	var value any
	var e error
	if r.URL.Path == "/api/device-identity/request/begin" {
		var v struct {
			Username string `json:"username"`
			Label    string `json:"label"`
		}
		if !decodeDeviceProof(w, r, &v) {
			return
		}
		if len(v.Username) > 48 || len(v.Label) > 256 || len(r.CookiesNamed(loginIntentCookie)) != 1 {
			fileServerProblem(w, 401, "device_request_unavailable")
			return
		}
		if !s.deviceRate(r, "begin", v.Username, 8) {
			fileServerProblem(w, 429, "rate_limited")
			return
		}
		lease, ok := s.reserveLoginIntent(r)
		if !ok {
			fileServerProblem(w, 401, "device_request_unavailable")
			return
		}
		binding := s.deviceBinding(lease)
		a, err := s.gateway.BeginDeviceAuthorization(r.Context(), v.Username, v.Label, binding)
		if err != nil {
			s.deviceProblem(w, err)
			return
		}
		if !s.recordDeviceRequest(a, lease, binding) {
			s.gateway.CancelDeviceRequest(a.RequestID, binding)
			fileServerProblem(w, 401, "device_request_unavailable")
			return
		}
		value = a
	} else {
		var v struct {
			RequestID string          `json:"requestId"`
			Response  json.RawMessage `json:"response,omitempty"`
		}
		if !decodeDeviceProof(w, r, &v) {
			return
		}
		if !s.deviceRate(r, "request", v.RequestID, 32) {
			fileServerProblem(w, 429, "rate_limited")
			return
		}
		proof := strings.HasSuffix(r.URL.Path, "/register") || strings.HasSuffix(r.URL.Path, "/prove")
		if proof != (len(v.Response) > 0) {
			fileServerProblem(w, 400, "device_invalid")
			return
		}
		a, status := s.deviceRequest(r, v.RequestID, strings.HasSuffix(r.URL.Path, "/status"))
		if status != 0 {
			if status == 429 {
				fileServerProblem(w, 429, "slow_down")
				return
			}
			fileServerProblem(w, status, "device_request_unavailable")
			return
		}
		switch r.URL.Path {
		case "/api/device-identity/request/register":
			value, e = s.gateway.FinishDeviceRegistration(r.Context(), v.RequestID, a.binding, v.Response)
		case "/api/device-identity/request/prove":
			value, e = s.gateway.FinishDeviceProof(r.Context(), v.RequestID, a.binding, v.Response)
		case "/api/device-identity/request/status":
			value, e = s.gateway.ReadDeviceRequest(v.RequestID, a.binding)
		case "/api/device-identity/request/cancel":
			// Approval and cancellation serialize in the core. A late cancel must never
			// claim that an already accepted persistent authorization was undone.
			value, e = s.gateway.CancelDeviceRequestWithStatus(v.RequestID, a.binding)
		}
	}
	if e != nil {
		s.deviceProblem(w, e)
		return
	}
	fileServerJSON(w, 200, value)
}

// Existing strict WebAuthn outer decoder is reused. Ensure every early decoder
// error also stops net/http from draining an unread HTTP/1 body after our read
// deadline is restored; successful control requests retain normal keep-alive.
func decodeDeviceProof(w http.ResponseWriter, r *http.Request, out any) bool {
	w.Header().Set("Connection", "close")
	if !decodePasskey(w, r, out) {
		return false
	}
	w.Header().Del("Connection")
	return true
}
