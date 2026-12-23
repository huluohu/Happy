package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type loginSecrets struct{ token, password string }

func (loginSecrets) Format(s fmt.State, _ rune) { io.WriteString(s, "[redacted login secrets]") }

type loginInput struct {
	kind, username string
	secrets        *loginSecrets
}

func (loginInput) Format(s fmt.State, _ rune) { io.WriteString(s, "[redacted login input]") }

func decodeLogin(w http.ResponseWriter, r *http.Request) (loginInput, bool) {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return loginInput{}, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) {
		problem(w, 400, "invalid_input")
		return loginInput{}, false
	}
	defer clear(raw)
	invalid := func() (loginInput, bool) { problem(w, 400, "invalid_input"); return loginInput{}, false }
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	input := loginInput{secrets: &loginSecrets{}}
	seen := map[string]bool{}
	for d.More() {
		keyToken, e := d.Token()
		if e != nil {
			return invalid()
		}
		key, ok := keyToken.(string)
		if !ok || seen[key] {
			return invalid()
		}
		seen[key] = true
		valueToken, e := d.Token()
		if e != nil {
			return invalid()
		}
		value, ok := valueToken.(string)
		if !ok {
			return invalid()
		}
		switch key {
		case "token":
			if len(value) > 256 {
				return invalid()
			}
			input.secrets.token = value
		case "username":
			if len(value) > 48 {
				return invalid()
			}
			input.username = value
		case "password":
			if len(value) > 1024 {
				return invalid()
			}
			input.secrets.password = value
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
	if seen["token"] && len(seen) == 1 {
		input.kind = "bootstrap-token"
		return input, true
	}
	if !seen["token"] && seen["username"] && seen["password"] && len(seen) == 2 {
		input.kind = "local-account"
		return input, true
	}
	return invalid()
}

func newStampKey() [32]byte {
	var key [32]byte
	if _, e := rand.Read(key[:]); e != nil {
		panic(e)
	}
	return key
}
func newSessionToken() (string, error) {
	var token [32]byte
	if _, e := rand.Read(token[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(token[:]), nil
}
func (s *Server) sessionStamp(p core.Principal) string {
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("session-v1:" + p.Session))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) reserveLoginAttempt(input loginInput, remote string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rotateLoginWindowLocked(time.Now())
	s.attempts++
	if s.attempts > 10 {
		return false
	}
	if input.kind != "local-account" {
		return true
	}
	host, _, e := net.SplitHostPort(remote)
	if e != nil || len(host) > 256 {
		host = "unresolved-source"
	}
	userDigest := sha256.Sum256([]byte(strings.ToLower(input.username)))
	sourceDigest := sha256.Sum256([]byte(host))
	if s.loginBuckets == nil {
		s.loginBuckets = map[string]int{}
	}
	userKey := "user:" + hex.EncodeToString(userDigest[:])
	sourceKey := "source:" + hex.EncodeToString(sourceDigest[:])
	s.loginBuckets[userKey]++
	s.loginBuckets[sourceKey]++
	return s.loginBuckets[userKey] <= 5 && s.loginBuckets[sourceKey] <= 8
}

// rotateLoginWindowLocked starts a fresh one-minute window of attempt counts.
func (s *Server) rotateLoginWindowLocked(now time.Time) {
	if now.Sub(s.window) > time.Minute {
		s.window = now
		s.attempts = 0
		s.loginBuckets = map[string]int{}
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	input, ok := decodeLogin(w, r)
	if !ok {
		return
	}
	if !s.reserveLoginAttempt(input, r.RemoteAddr) {
		problem(w, 429, "rate_limited")
		return
	}
	lease, ok := s.reserveLoginIntent(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	id, e := newSessionToken()
	if e != nil {
		problem(w, 503, "session_unavailable")
		return
	}
	var principal core.Principal
	if input.kind == "bootstrap-token" {
		if subtle.ConstantTimeCompare([]byte(input.secrets.token), []byte(s.token)) != 1 {
			problem(w, 401, "unauthorized")
			return
		}
		principal = core.Principal{Actor: "local-owner", Session: id, Role: "owner"}
	} else {
		principal, e = s.gateway.AuthenticateIdentity(input.username, input.secrets.password, id)
		if e != nil {
			if e.Error() == "password_busy" || e.Error() == "session_capacity" {
				problem(w, 429, "rate_limited")
			} else {
				problem(w, 401, "unauthorized")
			}
			return
		}
	}
	s.issueSession(w, r, principal, lease)
}

func (s *Server) authenticationMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	mode := s.gateway.AuthenticationMode()
	if mode != "recovery" && !s.establishLoginIntent(w, r) {
		return
	}
	write(w, 200, map[string]string{"kind": mode})
}

func (s *Server) ownerStamp(p core.Principal) string {
	raw, _ := json.Marshal(struct {
		Actor, Epoch, Role string
		Version            uint64
		Scoped             bool
		Scopes             map[string]bool
	}{p.Actor, p.IdentityEpoch, p.Role, p.AuthVersion, p.Scoped, p.ServiceNames})
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("owner-v1:"))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) trackedSessionMatches(r *http.Request, p core.Principal) bool {
	values := r.Header.Values("X-Happy-Session")
	if len(values) == 0 {
		return true
	}
	return len(values) == 1 && subtle.ConstantTimeCompare([]byte(values[0]), []byte(s.sessionStamp(p))) == 1
}
func writeCapability(p core.Principal) bool {
	if p.Role != "owner" {
		return false
	}
	if !p.Scoped {
		return true
	}
	for _, allowed := range p.ServiceNames {
		if allowed {
			return true
		}
	}
	return false
}
