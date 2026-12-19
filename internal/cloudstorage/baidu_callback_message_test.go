package cloudstorage

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBaiduCallbackShowsLocalizedNextActionWithoutCompletingGrant(t *testing.T) {
	for _, tc := range []struct{ lang, tag, received, denied string }{
		{"zh-CN,en;q=0.5", "zh-Hans", "尚未连接", "重新发起"},
		{"zh-TW", "zh-Hant", "尚未連線", "重新發起"},
		{"lzh-Hant", "lzh-Hant", "尚未接通", "再行請授"},
		{"en-US", "en", "not connected", "start again"},
		{"de, fr-CA;q=0.8", "fr", "pas encore connecté", "recommencer"},
		{"eo", "eo", "ankoraŭ ne konektita", "rekomenci"},
		{"fr;q=0,en;q=0.5", "en", "not connected", "start again"},
		{"de", "en", "not connected", "start again"},
		{"", "en", "not connected", "start again"},
	} {
		t.Run(tc.tag+"/"+tc.lang, func(t *testing.T) {
			for _, denied := range []bool{false, true} {
				const owner = "fixture-owner"
				const callback = "http://127.0.0.1:8902/registered/baidu"
				target, err := url.Parse(callback)
				if err != nil {
					t.Fatal(err)
				}
				state, _, consent, err := newRegionalConsent("baidu", owner, time.Now(), false)
				if err != nil {
					t.Fatal(err)
				}
				session := newBaiduDirectoryState(t.Context(), baiduDirectoryConfig{callback: callback}, state, consent,
					baiduDirectoryFixtureTransport(func(*http.Request) (*http.Response, error) {
						t.Error("callback presentation started an exchange")
						return nil, ErrProvider
					}))
				defer session.cancel()
				query := url.Values{"state": {state}}
				message, status, codes := tc.received, http.StatusOK, 1
				if denied {
					query.Set("error", "access_denied")
					query.Set("error_description", "owned-not-for-display")
					message, status, codes = tc.denied, http.StatusForbidden, 0
				} else {
					query.Set("code", "owned-not-for-display")
				}
				req := httptest.NewRequest(http.MethodGet, target.Path+"?"+query.Encode(), nil)
				req.Host = target.Host
				req.Header.Set("Accept-Language", tc.lang)
				w := httptest.NewRecorder()
				session.callbackHandler(owner, target, func(*http.Request) bool { return true }, func() {}, true).ServeHTTP(w, req)
				if w.Code != status || len(session.codes) != codes || w.Header().Get("Content-Language") != tc.tag ||
					!strings.Contains(w.Body.String(), message) || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
					t.Errorf("denied=%v: unexpected localized callback acknowledgment: status=%d locale=%q", denied, w.Code, w.Header().Get("Content-Language"))
				}
				if strings.Contains(w.Body.String(), state) || strings.Contains(w.Body.String(), "owned-not-for-display") || w.Header().Get("Location") != "" {
					t.Error("response reflected callback input or added a redirect")
				}
			}
		})
	}
}
