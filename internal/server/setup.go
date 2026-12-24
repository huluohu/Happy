package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// setupInput is the first-owner form. confirm is compared and then dropped.
type setupInput struct{ username, displayName, password, confirm string }

// setup creates the first owner over HTTP, with or without TLS, and signs them
// in. The route exists only while no owner does.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if s.gateway.AuthenticationMode() != "setup" {
		problem(w, 404, "not_found")
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	input, ok := decodeSetup(w, r)
	if !ok {
		return
	}
	if !s.reserveSetupAttempt(r.RemoteAddr) {
		problem(w, 429, "rate_limited")
		return
	}
	lease, ok := s.reserveLoginIntent(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	if input.password != input.confirm {
		problem(w, 400, "invalid_input")
		return
	}
	account, e := s.gateway.InitializeIdentity(core.SetupDraft{Username: input.username, DisplayName: input.displayName}, input.password)
	if e != nil && account.ID == "" {
		if e.Error() == "identity_initialized" {
			// Another request finished setup first.
			problem(w, 404, "not_found")
			return
		}
		s.err(w, e)
		return
	}
	if e != nil {
		// The owner exists; only the mounted user-files directory is not
		// their folder library. Say so without a path, and sign them in.
		log.Printf("Happy: the first administrator was created, but the user-files directory was not enrolled as the folder library (%s).", e.Error())
	}
	id, e := newSessionToken()
	if e != nil {
		problem(w, 503, "session_unavailable")
		return
	}
	principal, e := s.gateway.AuthenticateIdentity(account.Username, input.password, id)
	if e != nil {
		s.err(w, e)
		return
	}
	s.issueSession(w, r, principal, lease)
}

// reserveSetupAttempt admits eight attempts per source per minute, in the
// window and bucket table login uses.
func (s *Server) reserveSetupAttempt(remote string) bool {
	host, _, e := net.SplitHostPort(remote)
	if e != nil || len(host) > 256 {
		host = "unresolved-source"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rotateLoginWindowLocked(time.Now())
	digest := sha256.Sum256([]byte(host))
	if s.loginBuckets == nil {
		s.loginBuckets = map[string]int{}
	}
	key := "setup-source:" + hex.EncodeToString(digest[:])
	s.loginBuckets[key]++
	return s.loginBuckets[key] <= 8
}

// decodeSetup reads one JSON object of string fields and nothing else. A
// rejected body is never echoed.
func decodeSetup(w http.ResponseWriter, r *http.Request) (setupInput, bool) {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return setupInput{}, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		problem(w, 400, "invalid_input")
		return setupInput{}, false
	}
	defer clear(raw)
	invalid := func() (setupInput, bool) { problem(w, 400, "invalid_input"); return setupInput{}, false }
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	var input setupInput
	seen := map[string]bool{}
	for d.More() {
		token, e = d.Token()
		key, ok := token.(string)
		if e != nil || !ok || seen[key] {
			return invalid()
		}
		seen[key] = true
		valueToken, e := d.Token()
		value, ok := valueToken.(string)
		if e != nil || !ok {
			return invalid()
		}
		switch key {
		case "username":
			if len(value) > 48 {
				return invalid()
			}
			input.username = value
		case "displayName":
			if utf8.RuneCountInString(value) > 80 {
				return invalid()
			}
			input.displayName = value
		case "password":
			if len(value) > 1024 {
				return invalid()
			}
			input.password = value
		case "confirm":
			if len(value) > 1024 {
				return invalid()
			}
			input.confirm = value
		default:
			return invalid()
		}
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return invalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	if !seen["username"] || !seen["password"] || !seen["confirm"] {
		return invalid()
	}
	return input, true
}
