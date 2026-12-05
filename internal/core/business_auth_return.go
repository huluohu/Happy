package core

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

type businessReturnState uint8

const (
	businessReturnNone businessReturnState = iota
	businessReturnReady
	businessReturnUnavailable
)

type businessReturnPage struct {
	Token string
	State businessReturnState
}

type businessReturnIntent struct {
	binding      businessAuthBinding
	scope        businessReturnScope
	host, target string
	source       [32]byte
	expires      time.Time
}

const (
	businessReturnTTL        = 5 * time.Minute
	businessReturnMaxRuntime = 128
	businessReturnMaxGlobal  = 4096
	businessReturnMaxSource  = 8
)

// Return intents never consume the independent session or login-attempt budget.
var businessReturnCount atomic.Int64

// Validation never normalizes a query, strips it, or falls back from bad RawPath.
// The real shared selector must separately prove ownership before mint/lookup.
func businessReturnTarget(r *http.Request, s Spec) (string, bool) {
	if r == nil || r.URL == nil || len(r.Host) == 0 || len(r.Host) > 512 {
		return "", false
	}
	u := r.URL
	if u.Scheme != "" || u.Opaque != "" || u.User != nil || u.Host != "" || u.Fragment != "" || u.RawFragment != "" || len(u.Path) > 2048 || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return "", false
	}
	escaped := u.EscapedPath()
	if u.RawPath != "" {
		decoded, err := url.PathUnescape(u.RawPath)
		if err != nil || decoded != u.Path || escaped != u.RawPath {
			return "", false
		}
	}
	if len(escaped) == 0 || len(escaped) > 6144 {
		return "", false
	}
	if _, err := staticRequestPath(r); err != nil {
		return "", false
	}
	if reserved, ambiguous := businessEndpointPath(r); reserved || ambiguous {
		return "", false
	}
	validate := validateProxyRequest
	if s.Kind == "static" {
		validate = validateStaticRequest
	}
	if _, status := validate(s, httpRouteAuthority(s), r); status != 0 {
		return "", false
	}
	if len(u.RawQuery) > 1024 {
		return "", false
	}
	for i := 0; i < len(u.RawQuery); i++ {
		c := u.RawQuery[i]
		if c < 0x20 || c > 0x7e || c == '#' || c == '\\' {
			return "", false
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", false
	}
	for key, values := range query {
		if strings.IndexFunc(key, unicode.IsControl) >= 0 {
			return "", false
		}
		for _, value := range values {
			if strings.IndexFunc(value, unicode.IsControl) >= 0 {
				return "", false
			}
		}
	}
	target := escaped
	if u.RawQuery != "" || u.ForceQuery {
		target += "?" + u.RawQuery
	}
	if len(target) > 8192 {
		return "", false
	}
	return target, true
}

// Presence matters even for an empty Authorization/Fetch Metadata field.
func businessReturnHeaderPresent(h http.Header, name string) bool {
	for key := range h {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func businessReturnEligible(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet || !businessAuthWantsHTML(r) || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody || len(r.TransferEncoding) != 0 || businessReturnHeaderPresent(r.Header, "Transfer-Encoding") || businessReturnHeaderPresent(r.Header, "Authorization") || businessReturnHeaderPresent(r.Header, "Upgrade") {
		return false
	}
	for _, value := range r.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return false
			}
		}
	}
	for _, name := range []string{"Purpose", "Sec-Purpose"} {
		for _, value := range r.Header.Values(name) {
			value = strings.ToLower(value)
			if strings.Contains(value, "prefetch") || strings.Contains(value, "prerender") {
				return false
			}
		}
	}
	mode, dest := r.Header.Values("Sec-Fetch-Mode"), r.Header.Values("Sec-Fetch-Dest")
	if businessReturnHeaderPresent(r.Header, "Sec-Fetch-Mode") || businessReturnHeaderPresent(r.Header, "Sec-Fetch-Dest") {
		if len(mode) != 1 || mode[0] != "navigate" || len(dest) != 1 || dest[0] != "document" {
			return false
		}
	}
	scope, ok := businessReturnScopeFrom(r)
	return ok && scope.listener != nil && scope.forward != nil && scope.frontend != nil
}

func (b *businessAuthRuntime) mintReturn(r *http.Request, s Spec) businessReturnPage {
	unavailable := businessReturnPage{State: businessReturnUnavailable}
	// live may take g.mu: it must run before either h.mu or b.mu.
	if !b.valid() || !businessReturnEligible(r) || r.TLS == nil || s.HTTPAuth == nil || s.HTTPAuth.Mode != "session" || b.binding.service != s.Name || b.binding.policyDigest != digest(s) {
		return unavailable
	}
	target, ok := businessReturnTarget(r, s)
	if !ok {
		return unavailable
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return unavailable
	}
	source := sha256.Sum256([]byte(peer.Addr().Unmap().WithZone("").String()))
	scope, _ := businessReturnScopeFrom(r)
	h := scope.listener
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.returnOwnerLocked(r, b, scope, target) || !h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login") {
		return unavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return unavailable
	}
	now := time.Now()
	b.pruneReturnsLocked(now)
	// Always restore the timer after pruning, including failed allocation.
	defer b.armReturnTimerLocked()
	if len(b.returns) >= businessReturnMaxRuntime {
		return unavailable
	}
	count := 0
	for _, entry := range b.returns {
		if entry.source == source {
			count++
		}
	}
	if count >= businessReturnMaxSource {
		return unavailable
	}
	token := NewID()
	key := sha256.Sum256([]byte(token))
	if _, exists := b.returns[key]; exists {
		return unavailable
	}
	for {
		count := businessReturnCount.Load()
		if count >= businessReturnMaxGlobal {
			return unavailable
		}
		if businessReturnCount.CompareAndSwap(count, count+1) {
			break
		}
	}
	b.returns[key] = businessReturnIntent{binding: b.binding, scope: scope, host: strings.Clone(r.Host), target: strings.Clone(target), source: source, expires: now.Add(businessReturnTTL)}
	return businessReturnPage{Token: token, State: businessReturnReady}
}

func businessReturnKey(token string) ([32]byte, bool) {
	if len(token) != 48 {
		return [32]byte{}, false
	}
	for i := 0; i < len(token); i++ {
		if !(token[i] >= '0' && token[i] <= '9' || token[i] >= 'a' && token[i] <= 'f') {
			return [32]byte{}, false
		}
	}
	return sha256.Sum256([]byte(token)), true
}

func (b *businessAuthRuntime) lookupReturn(r *http.Request, token string) (businessReturnPage, bool) {
	unavailable := businessReturnPage{State: businessReturnUnavailable}
	if r == nil || !b.valid() {
		return unavailable, false
	}
	key, ok := businessReturnKey(token)
	if !ok {
		return unavailable, false
	}
	scope, ok := businessReturnScopeFrom(r)
	if !ok || scope.listener == nil {
		return unavailable, false
	}
	h := scope.listener
	h.mu.RLock()
	defer h.mu.RUnlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return unavailable, false
	}
	now := time.Now()
	b.pruneReturnsLocked(now)
	defer b.armReturnTimerLocked()
	entry, exists := b.returns[key]
	// A foreign Host or listener cannot revoke a still-valid navigation with its token.
	if !exists || entry.host != r.Host || entry.scope.listener != h {
		return unavailable, false
	}
	if !now.Before(entry.expires) || entry.binding != b.binding || !h.returnOwnerLocked(r, b, entry.scope, entry.target) || !h.returnOwnerLocked(r, b, entry.scope, businessMount(entry.scope.forward.spec)+".happy-auth/login") {
		b.deleteReturnLocked(key)
		return unavailable, false
	}
	if scope != entry.scope {
		return unavailable, false
	}
	return businessReturnPage{Token: strings.Clone(token), State: businessReturnReady}, true
}

// Caller holds b.mu. Expiry/deletion does not invalidate still-live logout
// challenges. Task 3's successful consumption separately clears bound challenges.
func (b *businessAuthRuntime) deleteReturnLocked(key [32]byte) {
	if _, ok := b.returns[key]; ok {
		delete(b.returns, key)
		businessReturnCount.Add(-1)
	}
}
func (b *businessAuthRuntime) pruneReturnsLocked(now time.Time) {
	for key, entry := range b.returns {
		if !now.Before(entry.expires) {
			b.deleteReturnLocked(key)
		}
	}
}

// Caller holds b.mu. Stop cannot recall an already queued callback, so every
// replacement (including empty/closed) advances the callback's generation.
func (b *businessAuthRuntime) armReturnTimerLocked() {
	b.returnTimerGeneration++
	if b.returnTimer != nil {
		b.returnTimer.Stop()
		b.returnTimer = nil
	}
	if b.closed || len(b.returns) == 0 {
		return
	}
	var earliest time.Time
	for _, entry := range b.returns {
		if earliest.IsZero() || entry.expires.Before(earliest) {
			earliest = entry.expires
		}
	}
	generation := b.returnTimerGeneration
	b.returnTimer = time.AfterFunc(time.Until(earliest), func() { b.expireReturns(generation) })
}
func (b *businessAuthRuntime) expireReturns(generation uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || generation != b.returnTimerGeneration {
		return
	}
	b.pruneReturnsLocked(time.Now())
	b.armReturnTimerLocked()
}

// Root recovery is also checked with the current selector, never a mount-only
// guess. The caller supplies the scope captured by actual shared dispatch.
func (b *businessAuthRuntime) businessRootOwner(r *http.Request, s Spec) bool {
	if !b.valid() {
		return false
	}
	scope, ok := businessReturnScopeFrom(r)
	if !ok || scope.listener == nil {
		return false
	}
	h := scope.listener
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.returnOwnerLocked(r, b, scope, businessMount(s)) && h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login")
}

func (b *businessAuthRuntime) consumeReturnLocked(key [32]byte) {
	b.deleteReturnLocked(key)
	for k, c := range b.challenges {
		if c.returnKey == key {
			delete(b.challenges, k)
		}
	}
	b.armReturnTimerLocked()
}

func (b *businessAuthRuntime) finishBusinessLogin(r *http.Request, s Spec, challenge businessAuthChallenge, ret businessReturnPage, session *businessAuthSession) (cookie *http.Cookie, location, code string, status int) {
	locked := func() (*http.Cookie, string, string, int) { return nil, "", "business_auth_locked", 503 }
	if !b.valid() || r.Context().Err() != nil {
		return locked()
	}
	scope, ok := businessReturnScopeFrom(r)
	if !ok || scope.listener == nil {
		return locked()
	}
	h := scope.listener
	h.mu.RLock()
	b.mu.Lock()
	unlock := func() { b.mu.Unlock(); h.mu.RUnlock() }
	if b.closed || b.ctx.Err() != nil || b.binding.service != s.Name || b.binding.policyDigest != digest(s) || challenge.host != r.Host {
		unlock()
		return locked()
	}
	// Authority loss stays locked. A consumed proof that aged out while the
	// verifier or final locks were pending needs an explicit fresh-form GET.
	// Decide before touching the intent or allocating/continuing a session.
	if !time.Now().Before(challenge.expires) {
		// Do not offer form recovery after scope/owner loss. Keep this check
		// expiry-only so a live proof retains the existing return-410 path.
		owner := h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login")
		unlock()
		if !owner {
			return locked()
		}
		return nil, "", "business_auth_forbidden", 403
	}
	location = businessMount(s)
	var key [32]byte
	if ret.State == businessReturnReady {
		var valid bool
		key, valid = businessReturnKey(ret.Token)
		entry, exists := b.returns[key]
		if !valid || challenge.returnKey != key || !exists || entry.host != r.Host || entry.binding != b.binding || entry.scope != scope || !time.Now().Before(entry.expires) || !h.returnOwnerLocked(r, b, scope, entry.target) || !h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login") {
			unlock()
			return nil, "", "business_auth_return_unavailable", 410
		}
		location = entry.target
	} else if ret.State != businessReturnNone || challenge.returnKey != ([32]byte{}) || !h.returnOwnerLocked(r, b, scope, location) || !h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login") {
		unlock()
		return locked()
	}
	var sessionKey [32]byte
	if session != nil {
		token, valid := b.requestToken(r)
		if challenge.purpose != businessChallengeContinue || !valid || b.sessions[token] != session || session.host != r.Host || !time.Now().Before(session.expires) || session.ctx.Err() != nil {
			unlock()
			return nil, "", "business_auth_required", 401
		}
	} else {
		if challenge.purpose != businessChallengeLogin {
			unlock()
			return locked()
		}
		if len(b.sessions) >= 128 {
			unlock()
			return nil, "", "business_auth_busy", 503
		}
		if businessSessionCount.Add(1) > 4096 {
			businessSessionCount.Add(-1)
			unlock()
			return nil, "", "business_auth_busy", 503
		}
		token := NewID()
		sessionKey = sha256.Sum256([]byte(token))
		if _, exists := b.sessions[sessionKey]; exists {
			businessSessionCount.Add(-1)
			unlock()
			return nil, "", "business_auth_busy", 503
		}
		ctx, cancel := context.WithCancel(b.ctx)
		entry := &businessAuthSession{host: strings.Clone(r.Host), expires: time.Now().Add(30 * time.Minute), ctx: ctx, cancel: cancel}
		b.sessions[sessionKey] = entry
		entry.timer = time.AfterFunc(time.Until(entry.expires), func() { b.removeSession(sessionKey) })
		cookie = &http.Cookie{Name: b.cookieName, Value: token, Path: httpRoutePrefix(s), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 1800}
	}
	if ret.State == businessReturnReady {
		b.consumeReturnLocked(key)
	}
	unlock()
	// live can take g.mu. It and response writes must stay outside h/b locks.
	if !b.valid() || r.Context().Err() != nil {
		if cookie != nil {
			b.removeSession(sessionKey)
		}
		return locked()
	}
	return cookie, location, "", 303
}

func (b *businessAuthRuntime) finishBusinessLogout(r *http.Request, s Spec, challenge businessAuthChallenge) bool {
	if !b.valid() || r.Context().Err() != nil {
		return false
	}
	scope, ok := businessReturnScopeFrom(r)
	if !ok || scope.listener == nil {
		return false
	}
	h := scope.listener
	h.mu.RLock()
	b.mu.Lock()
	if b.closed || b.ctx.Err() != nil || !h.returnOwnerLocked(r, b, scope, businessMount(s)) || !h.returnOwnerLocked(r, b, scope, businessMount(s)+".happy-auth/login") {
		b.mu.Unlock()
		h.mu.RUnlock()
		return false
	}
	if key, valid := b.requestToken(r); valid {
		if session := b.sessions[key]; session != nil && session.host == r.Host {
			b.removeSessionLocked(key)
		}
	}
	if challenge.returnKey != ([32]byte{}) {
		b.consumeReturnLocked(challenge.returnKey)
	}
	b.mu.Unlock()
	h.mu.RUnlock()
	return b.valid() && r.Context().Err() == nil
}
