package core

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func businessMount(s Spec) string {
	p := httpRoutePrefix(s)
	if p == "/" {
		return "/"
	}
	return strings.TrimSuffix(p, "/") + "/"
}

func (b *businessAuthRuntime) issueAuthChallenges(r *http.Request, s Spec, ret businessReturnPage, signedIn bool) (csrf, continueCSRF string, ok bool) {
	var returnKey [32]byte
	if ret.State == businessReturnReady {
		var valid bool
		returnKey, valid = businessReturnKey(ret.Token)
		if !valid {
			return "", "", false
		}
	} else if ret.Token != "" || ret.State != businessReturnNone {
		return "", "", false
	}
	purpose, count := businessChallengeLogin, 1
	if signedIn {
		purpose = businessChallengeLogout
		if ret.State == businessReturnReady {
			count = 2
		}
	}
	token := NewID()
	key := sha256.Sum256([]byte(token))
	var next string
	var nextKey [32]byte
	if count == 2 {
		next = NewID()
		nextKey = sha256.Sum256([]byte(next))
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, c := range b.challenges {
		if !now.Before(c.expires) {
			delete(b.challenges, key)
		}
	}
	if b.closed || b.ctx.Err() != nil || len(b.challenges)+count > 128 {
		return "", "", false
	}
	if _, exists := b.challenges[key]; exists {
		return "", "", false
	}
	if count == 2 {
		if _, exists := b.challenges[nextKey]; exists || key == nextKey {
			return "", "", false
		}
	}
	b.challenges[key] = businessAuthChallenge{host: strings.Clone(r.Host), expires: now.Add(2 * time.Minute), purpose: purpose, returnKey: returnKey}
	if count == 2 {
		b.challenges[nextKey] = businessAuthChallenge{host: strings.Clone(r.Host), expires: now.Add(2 * time.Minute), purpose: businessChallengeContinue, returnKey: returnKey}
	}
	return token, next, true
}

func (b *businessAuthRuntime) serveAuth(w http.ResponseWriter, r *http.Request, s Spec) {
	authCache(w.Header())
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	mount := businessMount(s)
	login, logout := mount+".happy-auth/login", mount+".happy-auth/logout"
	ret := businessReturnPage{}
	reject := func(code string, status int) { writeBusinessAuthError(w, r, s, code, status, true, ret) }
	unavailable := func() {
		ret = businessReturnPage{State: businessReturnUnavailable}
		if !b.businessRootOwner(r, s) {
			reject("business_auth_locked", 503)
			return
		}
		reject("business_auth_return_unavailable", 410)
	}
	if s.HTTPAuth.Mode != "session" || (r.URL.Path != login && r.URL.Path != logout) {
		writeBusinessAuthError(w, r, s, "404 page not found", 404, false, ret)
		return
	}
	if r.Method == "GET" && r.URL.Path == login {
		if !b.allowAttempt(r) {
			reject("business_auth_busy", 429)
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || len(r.URL.RawQuery) > 256 || len(q["ri"]) > 1 {
			unavailable()
			return
		}
		if values, exists := q["ri"]; exists {
			var ok bool
			ret, ok = b.lookupReturn(r, values[0])
			if !ok {
				unavailable()
				return
			}
		}
		_, signedIn := b.currentSession(r)
		csrf, cont, ok := b.issueAuthChallenges(r, s, ret, signedIn)
		if !ok {
			reject("business_auth_busy", 503)
			return
		}
		if !b.valid() {
			reject("business_auth_locked", 503)
			return
		}
		kind := "login"
		if signedIn {
			kind = "session"
		}
		renderBusinessAuthPage(w, r, s, kind, "", csrf, cont, 200, businessAuthPreferencesFor(r, true), ret)
		return
	}
	if r.Method != "POST" {
		allow := "GET, POST"
		if r.URL.Path == logout {
			allow = "POST"
		}
		w.Header().Set("Allow", allow)
		reject("method_unavailable", 405)
		return
	}
	// Keep the original pre-body fences. Neither query nor Referer can supply ri.
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		reject("business_auth_forbidden", 403)
		return
	}
	if !b.allowAttempt(r) {
		reject("business_auth_busy", 429)
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if _, exists := q["ri"]; exists || e != nil || len(r.URL.RawQuery) > 256 {
		reject("business_auth_forbidden", 403)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer controller.SetReadDeadline(time.Time{})
	body, e := io.ReadAll(io.LimitReader(r.Body, 8193))
	if e != nil || len(body) > 8192 {
		reject("business_auth_invalid", 400)
		return
	}
	defer clear(body)
	form, e := url.ParseQuery(string(body))
	if e != nil || len(form["csrf"]) != 1 || len(form.Get("csrf")) != 48 || len(form["ri"]) > 1 {
		reject("business_auth_forbidden", 403)
		return
	}
	csrf := sha256.Sum256([]byte(form.Get("csrf")))
	b.mu.Lock()
	challenge, ok := b.challenges[csrf]
	delete(b.challenges, csrf)
	b.mu.Unlock()
	// A retry link may use only an independently validated current intent. CSRF
	// failure still takes precedence over missing/expired/consumed return state.
	supplied, hasReturn := form["ri"]
	var returnKey [32]byte
	var validKey bool
	if hasReturn {
		returnKey, validKey = businessReturnKey(supplied[0])
		if validKey {
			if p, valid := b.lookupReturn(r, supplied[0]); valid {
				ret = p
			}
		}
	}
	if !ok || challenge.host != r.Host || !time.Now().Before(challenge.expires) || !b.valid() || hasReturn && !validKey || challenge.returnKey != returnKey || hasReturn && challenge.returnKey == ([32]byte{}) {
		reject("business_auth_forbidden", 403)
		return
	}
	if r.URL.Path == logout {
		if challenge.purpose != businessChallengeLogout {
			reject("business_auth_forbidden", 403)
			return
		}
		// An expired intent must not disable an otherwise live logout proof.
		if !b.finishBusinessLogout(r, s, challenge) {
			reject("business_auth_locked", 503)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: b.cookieName, Value: "", Path: httpRoutePrefix(s), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		w.Header().Set("Location", mount)
		w.WriteHeader(303)
		return
	}
	if challenge.purpose != businessChallengeLogin && challenge.purpose != businessChallengeContinue {
		reject("business_auth_forbidden", 403)
		return
	}
	if hasReturn && ret.State != businessReturnReady {
		unavailable()
		return
	}
	var session *businessAuthSession
	if challenge.purpose == businessChallengeContinue {
		session, ok = b.currentSession(r)
		if !ok {
			if !b.valid() {
				reject("business_auth_locked", 503)
				return
			}
			b.writeBusinessSessionExpired(w, r, s, ret)
			return
		}
	} else {
		if len(form["username"]) != 1 || len(form["password"]) != 1 {
			reject("business_auth_required", 401)
			return
		}
		verified, err := b.verify(r, form.Get("username"), form.Get("password"))
		if err != nil {
			if err.Error() == "business_auth_locked" || !b.valid() {
				reject("business_auth_locked", 503)
				return
			}
			w.Header().Set("Retry-After", "1")
			reject("business_auth_busy", 503)
			return
		}
		if !verified {
			reject("business_auth_required", 401)
			return
		}
		b.successfulAttempt(r)
	}
	cookie, location, code, status := b.finishBusinessLogin(r, s, challenge, ret, session)
	if status != 303 {
		if status == 401 && challenge.purpose == businessChallengeContinue {
			b.writeBusinessSessionExpired(w, r, s, ret)
		} else if status == 410 {
			unavailable()
		} else {
			reject(code, status)
		}
		return
	}
	if cookie != nil {
		http.SetCookie(w, cookie)
	}
	w.Header().Set("Location", location)
	w.WriteHeader(303)
}

func (b *businessAuthRuntime) writeBusinessSessionExpired(w http.ResponseWriter, r *http.Request, s Spec, ret businessReturnPage) {
	authCache(w.Header())
	mergeAuthVary(w.Header(), "Accept", "Accept-Language")
	if businessAuthWantsHTML(r) {
		renderBusinessAuthPage(w, r, s, "session-expired", "business_auth_required", "", "", 401, businessAuthPreferencesFor(r, true), ret)
		return
	}
	http.Error(w, "business_auth_required", 401)
}
func (b *businessAuthRuntime) removeSession(key [32]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removeSessionLocked(key)
}
func (b *businessAuthRuntime) removeSessionLocked(key [32]byte) {
	if s := b.sessions[key]; s != nil {
		s.cancel()
		s.timer.Stop()
		delete(b.sessions, key)
		businessSessionCount.Add(-1)
	}
}
