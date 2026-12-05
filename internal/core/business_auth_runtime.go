package core

import (
	"context"
	"crypto/sha256"
	"happy.local/happy/internal/identity"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type businessAuthSession struct {
	host    string
	expires time.Time
	ctx     context.Context
	cancel  context.CancelFunc
	timer   *time.Timer
}
type businessAuthChallengePurpose uint8

const (
	businessChallengeLogin businessAuthChallengePurpose = iota + 1
	businessChallengeContinue
	businessChallengeLogout
)

type businessAuthChallenge struct {
	purpose   businessAuthChallengePurpose
	returnKey [32]byte
	host      string
	expires   time.Time
}
type businessAuthRate struct {
	start time.Time
	count int
}

var businessSessionCount atomic.Int64

// Waiting requests are bounded separately; identity retains its two active derivation slots.
var businessVerifyBudget = make(chan struct{}, 32)

// This grant has no management session pointer or management expiry.
type businessAuthBinding struct {
	service, generation, policyDigest, actor, identityEpoch string
	authVersion                                             uint64
}
type businessAuthRuntime struct {
	binding               businessAuthBinding
	cookieName            string
	users                 map[string]identity.Verifier
	fallback              identity.Verifier
	live                  func() bool
	ctx                   context.Context
	cancel                context.CancelFunc
	mu                    sync.Mutex
	closed                bool
	sessions              map[[32]byte]*businessAuthSession
	challenges            map[[32]byte]businessAuthChallenge
	rates                 map[string]businessAuthRate
	returns               map[[32]byte]businessReturnIntent
	returnTimer           *time.Timer
	returnTimerGeneration uint64
}

func newBusinessAuthRuntime(s Spec, username string, v identity.Verifier, live func() bool) *businessAuthRuntime {
	return newBusinessAuthUsersRuntime(s, []businessAuthCredential{{username: username, verifier: v}}, live)
}
func newBusinessAuthUsersRuntime(s Spec, credentials []businessAuthCredential, live func() bool) *businessAuthRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	generation := NewID()
	users := make(map[string]identity.Verifier, len(credentials))
	for _, u := range credentials {
		users[u.username] = u.verifier
	}
	var fallback identity.Verifier
	if len(credentials) > 0 {
		fallback = credentials[0].verifier
	}
	return &businessAuthRuntime{binding: businessAuthBinding{service: s.Name, generation: generation, policyDigest: digest(s)}, users: users, fallback: fallback, live: live, ctx: ctx, cancel: cancel, cookieName: "__Secure-happy-business-" + generation[:24], sessions: map[[32]byte]*businessAuthSession{}, challenges: map[[32]byte]businessAuthChallenge{}, rates: map[string]businessAuthRate{}, returns: map[[32]byte]businessReturnIntent{}}
}
func (b *businessAuthRuntime) close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.cancel()
	for key, s := range b.sessions {
		s.cancel()
		s.timer.Stop()
		delete(b.sessions, key)
		businessSessionCount.Add(-1)
	}
	for key := range b.returns {
		b.deleteReturnLocked(key)
	}
	b.armReturnTimerLocked()
	clear(b.challenges)
	clear(b.rates)
	clear(b.users)
	b.users = nil
	b.fallback = identity.Verifier{}
}
func (b *businessAuthRuntime) valid() bool {
	return b != nil && b.ctx.Err() == nil && (b.live == nil || b.live())
}
func mergeAuthVary(h http.Header, fields ...string) {
	values := append(append([]string{}, h.Values("Vary")...), fields...)
	seen := map[string]bool{}
	merged := []string{}
	for _, value := range values {
		for _, field := range strings.Split(value, ",") {
			field = strings.TrimSpace(field)
			key := strings.ToLower(field)
			if field != "" && !seen[key] {
				seen[key] = true
				merged = append(merged, field)
			}
		}
	}
	h.Set("Vary", strings.Join(merged, ", "))
}
func authCache(h http.Header) {
	h.Set("Cache-Control", "no-store")
	mergeAuthVary(h, "Authorization", "Cookie")
}

type businessAuthWriter struct{ http.ResponseWriter }

func (w businessAuthWriter) WriteHeader(status int) {
	authCache(w.Header())
	w.ResponseWriter.WriteHeader(status)
}
func (w businessAuthWriter) Write(v []byte) (int, error) {
	authCache(w.Header())
	return w.ResponseWriter.Write(v)
}
func (w businessAuthWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func stripBusinessCredentials(r *http.Request) *http.Request {
	r = r.Clone(r.Context())
	r.Header.Del("Authorization")
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, "__Secure-happy-business-") {
			r.AddCookie(c)
		}
	}
	return r
}
func (b *businessAuthRuntime) allowAttempt(r *http.Request) bool {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	for k, v := range b.rates {
		if now.Sub(v.start) >= time.Minute {
			delete(b.rates, k)
		}
	}
	v, ok := b.rates[host]
	if !ok {
		if len(b.rates) >= 256 {
			return false
		}
		v.start = now
	}
	if v.count >= 10 {
		return false
	}
	v.count++
	b.rates[host] = v
	return true
}
func (b *businessAuthRuntime) verify(r *http.Request, username, password string) (bool, error) {
	return b.verifyWith(r, username, password, (*identity.Passwords)(nil).Verify)
}

// The proof primitive is injected at the derivation boundary; selection, queue,
// cancellation and authority checks remain identical in production and tests.
func (b *businessAuthRuntime) verifyWith(r *http.Request, username, password string, verify func(string, identity.Verifier) (bool, error)) (bool, error) {
	select {
	case businessVerifyBudget <- struct{}{}:
		defer func() { <-businessVerifyBudget }()
	default:
		return false, fail("password_busy")
	}
	b.mu.Lock()
	v, member := b.users[username]
	if !member {
		v = b.fallback
	}
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return false, fail("business_auth_locked")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	for {
		ok, e := verify(password, v)
		if e != nil && e.Error() == "password_busy" {
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, fail("password_busy")
			case <-b.ctx.Done():
				timer.Stop()
				return false, fail("business_auth_locked")
			case <-timer.C:
			}
			continue
		}
		if !b.valid() {
			return false, fail("business_auth_locked")
		}
		return e == nil && ok && member, nil
	}
}

// Only a successful business gate supplies these existing authority lifetimes.
// Neither request cleanup nor management logout revokes a committed grant.
type businessTransferAuthority struct {
	runtime context.Context
	session context.Context
}
type businessTransferAuthorityKey struct{}

func (a businessTransferAuthority) revoked() bool {
	return a.runtime != nil && a.runtime.Err() != nil || a.session != nil && a.session.Err() != nil
}

func (b *businessAuthRuntime) lease(r *http.Request, session *businessAuthSession) (*http.Request, func()) {
	authority := businessTransferAuthority{runtime: b.ctx}
	if session != nil {
		authority.session = session.ctx
	}
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), businessTransferAuthorityKey{}, authority))
	stop := context.AfterFunc(b.ctx, cancel)
	var sessionStop func() bool
	if session != nil {
		sessionStop = context.AfterFunc(session.ctx, cancel)
	}
	if b.ctx.Err() != nil || session != nil && session.ctx.Err() != nil {
		cancel()
	}
	return stripBusinessCredentials(r.WithContext(ctx)), func() {
		cancel()
		stop()
		if sessionStop != nil {
			sessionStop()
		}
	}
}
func (b *businessAuthRuntime) gate(w http.ResponseWriter, r *http.Request, s Spec) (*http.Request, func(), bool) {
	noop := func() {}
	authCache(w.Header())
	reject := func(code string, status int) (*http.Request, func(), bool) {
		mount := businessMount(s)
		authEndpoint := r.URL != nil && (r.URL.Path == mount+".happy-auth/login" || r.URL.Path == mount+".happy-auth/logout")
		ret := businessReturnPage{}
		if status == 401 && s.HTTPAuth.Mode == "session" && businessReturnEligible(r) {
			ret = b.mintReturn(r, s)
		}
		writeBusinessAuthError(w, r, s, code, status, authEndpoint, ret)
		return r, noop, false
	}
	if !b.valid() {
		return reject("business_auth_locked", 503)
	}
	if r.TLS == nil {
		return reject("business_auth_https_required", 426)
	}
	if b.binding.service != s.Name || b.binding.policyDigest != digest(s) {
		return reject("business_auth_locked", 503)
	}
	name, e := staticRequestPath(r)
	if e != nil {
		return reject("business_auth_path_invalid", 400)
	}
	if reservedAuthPath(name) {
		b.serveAuth(w, r, s)
		return r, noop, false
	}
	for _, prefix := range s.HTTPAuth.ExcludedPaths {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			out, release := b.lease(r, nil)
			return out, release, true
		}
	}
	var session *businessAuthSession
	if s.HTTPAuth.Mode == "basic" {
		values := r.Header.Values("Authorization")
		user, password, ok := r.BasicAuth()
		if len(values) != 1 || len(values[0]) > 2048 || !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="Happy business", charset="UTF-8"`)
			return reject("business_auth_required", 401)
		}
		if !b.allowAttempt(r) {
			w.Header().Set("Retry-After", "60")
			return reject("business_auth_busy", 429)
		}
		verified, e := b.verify(r, user, password)
		if e != nil {
			w.Header().Set("Retry-After", "1")
			return reject("business_auth_busy", 503)
		}
		if !verified {
			w.Header().Set("WWW-Authenticate", `Basic realm="Happy business", charset="UTF-8"`)
			return reject("business_auth_required", 401)
		}
		b.successfulAttempt(r)
	} else {
		var ok bool
		session, ok = b.currentSession(r)
		if !ok {
			if !b.valid() {
				return reject("business_auth_locked", 503)
			}
			return reject("business_auth_required", 401)
		}
	}
	if !b.valid() {
		return reject("business_auth_locked", 503)
	}
	out, release := b.lease(r, session)
	return out, release, true
}

// currentSession only reads the existing grant. It never rotates a cookie,
// extends a timer or creates a session, and has no management-session authority.
func (b *businessAuthRuntime) currentSession(r *http.Request) (*businessAuthSession, bool) {
	if !b.valid() {
		return nil, false
	}
	token, ok := b.requestToken(r)
	if !ok {
		return nil, false
	}
	b.mu.Lock()
	session := b.sessions[token]
	if b.closed || session != nil && (session.host != r.Host || !time.Now().Before(session.expires) || session.ctx.Err() != nil) {
		session = nil
	}
	b.mu.Unlock()
	if session == nil || !b.valid() {
		return nil, false
	}
	return session, true
}

func (b *businessAuthRuntime) requestToken(r *http.Request) ([32]byte, bool) {
	var value string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == b.cookieName {
			value = c.Value
			count++
		}
	}
	return sha256.Sum256([]byte(value)), count == 1 && len(value) == 48
}

// Failed proofs are bounded per source. Successful Basic asset requests must not
// spend a login-failure allowance, or ordinary pages fail after ten resources.
func (b *businessAuthRuntime) successfulAttempt(r *http.Request) {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return
	}
	b.mu.Lock()
	delete(b.rates, host)
	b.mu.Unlock()
}
