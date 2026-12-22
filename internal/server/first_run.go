package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/managementorigin"
	"happy.local/happy/internal/staticassets"
	"io"
	"io/fs"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// FirstRunClaim is the one-time setup submission. The ticket is the code the
// service log printed, which proves the caller also operates this host.
type FirstRunClaim struct{ Ticket, Username, DisplayName, Password, Confirm string }

func (FirstRunClaim) Format(s fmt.State, _ rune) { io.WriteString(s, "[redacted first-run claim]") }

type FirstRunOptions struct {
	Origin string
	Assets fs.FS
	Claim  func(FirstRunClaim) error
}

// FirstRun replaces the management gateway while no owner exists yet. Only
// the setup page, a setup-only readiness and mode, and one claim route are
// open; every management route stays closed until the process restarts.
type FirstRun struct {
	origin, host string
	static       http.Handler
	claim        func(FirstRunClaim) error
	done         chan struct{}
	mu           sync.Mutex
	complete     bool
	window       time.Time
	attempts     map[string]int
}

var errFirstRunClaimMissing = errors.New("first_run_claim_unavailable")

func NewFirstRun(o FirstRunOptions) (*FirstRun, error) {
	u, e := managementorigin.Parse(o.Origin)
	if e != nil {
		return nil, e
	}
	if o.Claim == nil {
		return nil, errFirstRunClaimMissing
	}
	f := &FirstRun{origin: o.Origin, host: u.Host, claim: o.Claim, done: make(chan struct{})}
	if o.Assets != nil {
		f.static = staticassets.New(o.Assets)
	}
	return f, nil
}

// Done closes once the first owner is enrolled and the caller should exit.
func (f *FirstRun) Done() <-chan struct{} { return f.done }

func decodeFirstRunClaim(w http.ResponseWriter, r *http.Request) (FirstRunClaim, bool) {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return FirstRunClaim{}, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) {
		problem(w, 400, "invalid_input")
		return FirstRunClaim{}, false
	}
	defer clear(raw)
	invalid := func() (FirstRunClaim, bool) { problem(w, 400, "invalid_input"); return FirstRunClaim{}, false }
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return invalid()
	}
	var c FirstRunClaim
	fields := map[string]*firstRunField{"ticket": {&c.Ticket, 64}, "username": {&c.Username, 48}, "displayName": {&c.DisplayName, 320}, "password": {&c.Password, 1024}, "confirm": {&c.Confirm, 1024}}
	for d.More() {
		keyToken, e := d.Token()
		key, ok := keyToken.(string)
		field, known := fields[key]
		if e != nil || !ok || !known {
			return invalid()
		}
		valueToken, e := d.Token()
		value, ok := valueToken.(string)
		if e != nil || !ok || len(value) > field.max {
			return invalid()
		}
		*field.value = value
		delete(fields, key)
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') || len(fields) != 0 {
		return invalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return invalid()
	}
	return c, true
}

type firstRunField struct {
	value *string
	max   int
}

var firstRunCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Eight well-formed attempts per minute from one source bound the password
// hashing and ticket guessing; the source is retained only as a digest.
func (f *FirstRun) reserveAttempt(remote string) bool {
	host, _, e := net.SplitHostPort(remote)
	if e != nil || len(host) > 256 {
		host = "unresolved-source"
	}
	digest := sha256.Sum256([]byte(host))
	key := hex.EncodeToString(digest[:])
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if now.Sub(f.window) > time.Minute {
		f.window = now
		f.attempts = nil
	}
	if f.attempts == nil {
		f.attempts = map[string]int{}
	}
	f.attempts[key]++
	return f.attempts[key] <= 8
}

func (f *FirstRun) serveClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	claim, ok := decodeFirstRunClaim(w, r)
	if !ok {
		return
	}
	if !f.reserveAttempt(r.RemoteAddr) {
		problem(w, 429, "rate_limited")
		return
	}
	// The claim runs to completion even if the browser leaves: a half-finished
	// enrollment must not depend on the same person submitting again.
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.complete {
		problem(w, 409, "first_run_complete")
		return
	}
	e := f.claim(claim)
	if e != nil {
		code := e.Error()
		if !firstRunCode.MatchString(code) {
			code = "first_run_unavailable"
		}
		// Only stable codes leave the process; an unexpected failure keeps its
		// detail in the service log of the host that is being set up.
		if code == "password_busy" {
			problem(w, 429, "rate_limited")
			return
		}
		problem(w, 409, code)
		return
	}
	f.complete = true
	close(f.done)
	write(w, 200, map[string]string{"status": "enrolled"})
}

func (f *FirstRun) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		fileServerProblem(w, 403, "tls_required")
		return
	}
	if r.Host != f.host {
		fileServerProblem(w, 403, "host_denied")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != f.origin || r.Method != "GET" && len(origins) != 1 {
		fileServerProblem(w, 403, "origin_denied")
		return
	}
	switch r.URL.Path {
	case "/health/ready":
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		write(w, 200, map[string]string{"status": "setup"})
	case "/api/auth/mode":
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		write(w, 200, map[string]string{"kind": "first-run"})
	case "/api/setup/claim":
		f.serveClaim(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/") {
			problem(w, 404, "not_found")
			return
		}
		if r.URL.Path == "/mcp" || r.Method != "GET" && r.Method != "HEAD" || f.static == nil {
			http.NotFound(w, r)
			return
		}
		f.static.ServeHTTP(w, r)
	}
}
