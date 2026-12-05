package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestBusinessAuthPagePreferences(t *testing.T) {
	for _, tc := range []struct {
		query, accept, locale, theme string
		endpoint                     bool
	}{
		{"", "", "en", "system", true},
		{"lang=fr&theme=cangqiu", "en", "fr", "cangqiu", true},
		{"lang=fr&theme=yaolu", "eo", "eo", "system", false},
		{"lang=fr&lang=en&theme=molin", "zh-TW", "zh-Hant", "molin", true},
		{"lang=invalid&theme=unknown", "fr-CA;q=0.8, en;q=0.2", "fr", "system", true},
		{"theme=yaolu&theme=molin", "zh-HK", "zh-Hant", "system", true},
		{"lang=eo&bad=%zz", "zh-SG", "zh-Hans", "system", true},
		{"lang=eo&x=" + strings.Repeat("a", 256), "en", "en", "system", true},
		{"", "zh;q=0.7, fr;q=0.9", "fr", "system", true},
		{"", "zh-CN-x-hant", "zh-Hans", "system", true},
		{"", "zh-x-hant", "zh-Hans", "system", true},
		{"", "zh-Hant-CN", "zh-Hant", "system", true},
		{"", "zh-Hans-TW", "zh-Hans", "system", true},
		{"", "eo-XX, fr;q=0.9", "eo", "system", true},
		{"", "lzh-Hant", "lzh-Hant", "system", true},
		{"", "und-FR, eo;q=0.9", "eo", "system", true},
		{"", "lzh, zh-Hant;q=0.8", "zh-Hant", "system", true},
		{"", "fr;q=NaN, eo;q=0, en;q=2, zh-CN;q=0.5", "zh-Hans", "system", true},
		{"", "fr;q=0.5, eo;q=0.5", "fr", "system", true},
		{"", strings.Repeat("de,", 16) + "fr", "en", "system", true},
		{"", "fr," + strings.Repeat("a", 1024), "en", "system", true},
	} {
		r := httptest.NewRequest("GET", "https://site.test/.happy-auth/login?"+tc.query, nil)
		r.Header.Set("Accept-Language", tc.accept)
		p := businessAuthPreferencesFor(r, tc.endpoint)
		if p.Locale != tc.locale || p.Theme != tc.theme {
			t.Errorf("%q/%q: %+v want %s/%s", tc.query, tc.accept, p, tc.locale, tc.theme)
		}
	}
	for _, locale := range []string{"zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"} {
		for _, theme := range []string{"system", "molin", "jize", "cangqiu", "yaolu"} {
			r := httptest.NewRequest("GET", "/?lang="+locale+"&theme="+theme, nil)
			p := businessAuthPreferencesFor(r, true)
			if p.Locale != locale || p.Theme != theme {
				t.Fatal(p)
			}
		}
	}
}

func TestBusinessAuthPageAccept(t *testing.T) {
	for _, tc := range []struct {
		fields []string
		want   bool
	}{
		{[]string{`application/json; profile="anything,text/html,anything"`}, false},
		{[]string{`text/html;q=0.5;q=0.5`}, false},
		{[]string{`text/html;q="0.5"`}, false},
		{[]string{"text/html;q =0.5"}, false},
		{[]string{"text/html;q= 0.5"}, false},
		{[]string{"text/html;q = 0.5"}, false},
		{[]string{"text/html; q=0.5"}, true},
		{[]string{"text/html; q=0.5 "}, true},
		{[]string{"text/html; q=0.5 ;"}, true},
		{[]string{"text/html;\tq=0.5\t;"}, true},
		{[]string{"text/html; q=0.5;"}, true},
		{[]string{"text/html;"}, true},
		{nil, false}, {[]string{"*/*"}, false}, {[]string{"text/*"}, false}, {[]string{"application/json"}, false},
		{[]string{"text/html"}, true}, {[]string{"application/json", "text/html;q=0.2"}, true},
		{[]string{"text/html;q=0"}, false}, {[]string{"text/html;q=NaN"}, false}, {[]string{"text/html;q=Infinity"}, false},
		{[]string{"text/html;q=1.1"}, false}, {[]string{"text/html;q=-1"}, false}, {[]string{"text/html;q=0.2;q=0.3"}, false},
		{[]string{"text/html;broken"}, false}, {[]string{"text/html;q=bad, text/html;q=0.5"}, true},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, v := range tc.fields {
			r.Header.Add("Accept", v)
		}
		if got := businessAuthWantsHTML(r); got != tc.want {
			t.Errorf("%v got %v", tc.fields, got)
		}
	}
}

func TestBusinessAuthPageURLNoRequestData(t *testing.T) {
	for _, mount := range []string{"/", "/site", "/" + strings.Repeat("a", 200)} {
		s := Spec{HTTPPathPrefix: mount}
		r := httptest.NewRequest("GET", "https://site.test/.happy-auth/login?lang=fr&theme=yaolu&next=https://evil.test/&username=secret-user&token=secret-token", nil)
		r.Header.Set("Referer", "https://evil.test/secret")
		for _, logout := range []bool{false, true} {
			p := businessAuthPreferencesFor(r, true)
			got := businessAuthPageURL(s, logout, p, businessReturnPage{})
			u, e := url.Parse(got)
			if e != nil {
				t.Fatal(e)
			}
			endpoint := "login"
			if logout {
				endpoint = "logout"
			}
			if u.Path != strings.TrimSuffix(mount, "/")+"/.happy-auth/"+endpoint || u.IsAbs() || u.Fragment != "" || u.RawQuery != "lang=fr&theme=yaolu" {
				t.Fatal(got)
			}
		}
	}
	got := businessAuthPageURL(Spec{}, false, businessAuthPreferences{Locale: `en"><script>`, Theme: "https://evil.test"}, businessReturnPage{})
	if got != "/.happy-auth/login?lang=en&theme=system" {
		t.Fatal(got)
	}
}

func parseAuthPage(t *testing.T, body string) []*html.Node {
	t.Helper()
	root, e := html.Parse(strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	var nodes []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		nodes = append(nodes, n)
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return nodes
}
func authAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
func TestBusinessAuthPageTemplateStates(t *testing.T) {
	for _, locale := range []string{"zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"} {
		for _, kind := range []string{"login", "session", "required", "credentials", "forbidden", "busy", "locked"} {
			r := httptest.NewRequest("GET", "https://site.test/private?username=NEVER_ECHO&password=NEVER_ECHO&next=https://evil.test/", nil)
			w := httptest.NewRecorder()
			status := 200
			code := ""
			if kind != "login" && kind != "session" {
				status = 401
				code = "business_auth_required"
			}
			renderBusinessAuthPage(w, r, Spec{HTTPPathPrefix: "/site"}, kind, code, strings.Repeat("a", 48), "", status, businessAuthPreferences{Locale: locale, Theme: "cangqiu"}, businessReturnPage{})
			if w.Code != status || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Content-Language") != locale || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s/%s headers: %v", locale, kind, w.Header())
			}
			body := w.Body.String()
			if strings.Contains(body, "NEVER_ECHO") || strings.Contains(body, "evil.test") || strings.Contains(body, "/api/") {
				t.Fatal("request or management data leaked")
			}
			posts, preferences, username, password := 0, 0, 0, 0
			for _, n := range parseAuthPage(t, body) {
				if n.Type != html.ElementNode {
					continue
				}
				if n.Data == "html" && (authAttr(n, "lang") != locale || authAttr(n, "data-theme") != "cangqiu") {
					t.Fatal("wrong document preferences")
				}
				if n.Data == "form" {
					if authAttr(n, "method") == "post" {
						posts++
						want := "/site/.happy-auth/login?lang=" + locale + "&theme=cangqiu"
						if kind == "session" {
							want = "/site/.happy-auth/logout?lang=" + locale + "&theme=cangqiu"
						}
						if authAttr(n, "action") != want {
							t.Fatal(authAttr(n, "action"))
						}
					} else {
						preferences++
						if authAttr(n, "method") != "get" || authAttr(n, "action") != "/site/.happy-auth/login" {
							t.Fatal("preference form boundary")
						}
						for _, c := range descendants(n) {
							if name := authAttr(c, "name"); name != "" && name != "lang" && name != "theme" {
								t.Fatal("secret in GET form", name)
							}
						}
					}
				}
				if n.Data == "input" {
					switch authAttr(n, "name") {
					case "username":
						username++
						if authAttr(n, "value") != "" || authAttr(n, "autocomplete") != "username" {
							t.Fatal("username echo")
						}
					case "password":
						password++
						if authAttr(n, "type") != "password" || authAttr(n, "autocomplete") != "current-password" {
							t.Fatal("password semantics")
						}
					}
				}
			}
			wantPosts := 0
			if kind == "login" || kind == "session" {
				wantPosts = 1
			}
			if posts != wantPosts || preferences != 1 || (kind == "login" && (username != 1 || password != 1)) || (kind != "login" && (username != 0 || password != 0)) {
				t.Fatalf("%s forms %d/%d inputs %d/%d", kind, posts, preferences, username, password)
			}
			if kind == "locked" && strings.Contains(body, `id="auth-retry"`) {
				t.Fatal("locked suggests login unlock")
			}
		}
	}
	r := httptest.NewRequest("HEAD", "/", nil)
	w := httptest.NewRecorder()
	renderBusinessAuthPage(w, r, Spec{}, "required", "business_auth_required", "", "", 401, businessAuthPreferences{Locale: "en", Theme: "system"}, businessReturnPage{})
	if w.Body.Len() != 0 || w.Code != 401 {
		t.Fatal("HEAD body")
	}
	w = httptest.NewRecorder()
	renderBusinessAuthPage(w, httptest.NewRequest("GET", "/", nil), Spec{}, "arbitrary", "<script>alert(1)</script>", "", "", 503, businessAuthPreferences{}, businessReturnPage{})
	if strings.Contains(w.Body.String(), "alert(1)") || !strings.Contains(w.Body.String(), "business_auth_locked") {
		t.Fatal("untrusted state/code")
	}
}
func descendants(n *html.Node) []*html.Node {
	var out []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		out = append(out, c)
		out = append(out, descendants(c)...)
	}
	return out
}

func TestBusinessAuthPageResources(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	renderBusinessAuthPage(w, r, Spec{}, "login", "", `"><script>alert(1)</script>`, "", 200, businessAuthPreferences{Locale: "en", Theme: "system"}, businessReturnPage{})
	if strings.Contains(w.Body.String(), `value=""><script>`) {
		t.Fatal("csrf not escaped")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-") || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "form-action 'self'") {
		t.Fatal(csp)
	}
	re := regexp.MustCompile(`(?s)<(style|script)(?:\s[^>]*)?>(.*?)</(?:style|script)>`)
	blocks := re.FindAllStringSubmatch(w.Body.String(), -1)
	if len(blocks) != 3 {
		t.Fatalf("want fixed CSS, JSON and JS, got %d", len(blocks))
	}
	for _, b := range blocks {
		hash := sha256.Sum256([]byte(b[2]))
		if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
			t.Fatalf("hash missing for %s", b[1])
		}
	}
	raw, e := os.ReadFile("business_auth_ui/messages.json")
	if e != nil {
		t.Fatal(e)
	}
	var catalog map[string]map[string]string
	if e = json.Unmarshal(raw, &catalog); e != nil {
		t.Fatal(e)
	}
	if len(catalog) != 6 {
		t.Fatal("six locales required")
	}
	for locale, m := range catalog {
		if len(m) != len(catalog["en"]) {
			t.Fatal("key drift", locale)
		}
		for k := range catalog["en"] {
			if strings.TrimSpace(m[k]) == "" {
				t.Fatal("missing translation", locale, k)
			}
		}
	}
}

func TestBusinessAuthPageAccessibleValidationFallback(t *testing.T) {
	for _, kind := range []string{"login", "credentials", "forbidden", "busy", "locked", "required"} {
		w := httptest.NewRecorder()
		renderBusinessAuthPage(w, httptest.NewRequest("GET", "/", nil), Spec{}, kind, "", "challenge", "", 200, businessAuthPreferences{Locale: "en", Theme: "system"}, businessReturnPage{})
		nodes := parseAuthPage(t, w.Body.String())
		byID := map[string]*html.Node{}
		for _, n := range nodes {
			if id := authAttr(n, "id"); id != "" {
				byID[id] = n
			}
		}
		if kind == "login" {
			if authHasAttr(byID["auth-form"], "novalidate") {
				t.Error("no-JS login disables native required validation")
			}
			for _, id := range []string{"auth-username", "auth-password"} {
				if !authHasAttr(byID[id], "required") {
					t.Error("missing native required constraint", id)
				}
				if byID[id+"-error"] == nil || !authHasAttr(byID[id+"-error"], "hidden") {
					t.Error("missing initially hidden field feedback", id)
				}
			}
		} else {
			if byID["auth-message"] == nil || authAttr(byID["auth-message"], "role") != "alert" {
				t.Error("error has no alert semantics", kind)
			}
			if authAttr(byID["auth-heading"], "aria-describedby") != "auth-description" || byID["auth-description"] == nil {
				t.Error("focused heading lacks error explanation", kind)
			}
			if !authHasAttr(byID["auth-heading"], "autofocus") {
				t.Error("no-JS error heading has no initial focus", kind)
			}
		}
	}
}
func authHasAttr(n *html.Node, key string) bool {
	if n == nil {
		return false
	}
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func TestBusinessAuthPageReferrerPolicyForNativeForms(t *testing.T) {
	for _, kind := range []string{"login", "session", "required", "credentials", "forbidden", "busy", "locked"} {
		t.Run(kind, func(t *testing.T) {
			w := httptest.NewRecorder()
			renderBusinessAuthPage(w, httptest.NewRequest("GET", "/site/.happy-auth/login?lang=en&next=private", nil), Spec{HTTPPathPrefix: "/site"}, kind, "", strings.Repeat("a", 48), "", 200, businessAuthPreferences{Locale: "en", Theme: "system"}, businessReturnPage{})
			hasPost := false
			for _, n := range parseAuthPage(t, w.Body.String()) {
				if n.Type == html.ElementNode && n.Data == "form" && authAttr(n, "method") == "post" {
					hasPost = true
				}
			}
			want := "no-referrer"
			if hasPost {
				want = "strict-origin"
			}
			if got := w.Header().Get("Referrer-Policy"); got != want {
				t.Fatalf("native POST=%v: Referrer-Policy=%q, want %q", hasPost, got, want)
			}
		})
	}
}

// This contract parses the delivered native HTML; the script is not needed to
// retain the return intent or distinguish continue from logout.
func TestBusinessAuthReturnPageContract(t *testing.T) {
	token, loginCSRF, continueCSRF := strings.Repeat("b", 48), strings.Repeat("c", 48), strings.Repeat("d", 48)
	for _, locale := range businessAuthLocales {
		for _, theme := range append([]string{"system"}, businessAuthThemes...) {
			for _, tc := range []struct {
				name, kind, code string
				status           int
				ret              businessReturnPage
				posts            int
				message          string
			}{
				{"login-ready", "login", "", 200, businessReturnPage{Token: token, State: businessReturnReady}, 1, "returnReady"},
				{"session-ready", "session", "", 200, businessReturnPage{Token: token, State: businessReturnReady}, 2, "returnReady"},
				{"required-ready", "required", "business_auth_required", 401, businessReturnPage{Token: token, State: businessReturnReady}, 0, "returnReady"},
				{"required-not-saved", "required", "business_auth_required", 401, businessReturnPage{State: businessReturnUnavailable}, 0, "returnNotSaved"},
				{"credentials-ready", "credentials", "business_auth_required", 401, businessReturnPage{Token: token, State: businessReturnReady}, 0, "returnReady"},
				{"forbidden-ready", "forbidden", "business_auth_forbidden", 403, businessReturnPage{Token: token, State: businessReturnReady}, 0, "returnReady"},
				{"session-expired", "session-expired", "business_auth_required", 401, businessReturnPage{Token: token, State: businessReturnReady}, 0, "returnReady"},
				{"unavailable", "return-unavailable", "business_auth_return_unavailable", 410, businessReturnPage{Token: token, State: businessReturnReady}, 0, ""},
				{"invalid-token", "login", "", 200, businessReturnPage{Token: `"><script>NEVER_TOKEN</script>`, State: businessReturnReady}, 1, ""},
				{"root-login", "login", "", 200, businessReturnPage{}, 1, ""},
				{"root-session", "session", "", 200, businessReturnPage{}, 1, ""},
				{"locked", "locked", "business_auth_locked", 503, businessReturnPage{Token: token, State: businessReturnReady}, 0, ""},
			} {
				t.Run(locale.Value+"/"+theme+"/"+tc.name, func(t *testing.T) {
					r := httptest.NewRequest("GET", "https://site.test/site/.happy-auth/login?next=NEVER_TARGET&username=NEVER_ACCOUNT&password=NEVER_PASSWORD&query=NEVER_QUERY", nil)
					w := httptest.NewRecorder()
					renderBusinessAuthPage(w, r, Spec{HTTPPathPrefix: "/site"}, tc.kind, tc.code, loginCSRF, continueCSRF, tc.status, businessAuthPreferences{Locale: locale.Value, Theme: theme}, tc.ret)
					if w.Code != tc.status {
						t.Fatalf("status=%d", w.Code)
					}
					body := w.Body.String()
					for _, secret := range []string{"NEVER_TARGET", "NEVER_ACCOUNT", "NEVER_PASSWORD", "NEVER_QUERY", "NEVER_TOKEN"} {
						if strings.Contains(body, secret) {
							t.Fatal("request data leaked", secret)
						}
					}
					nodes := parseAuthPage(t, body)
					byID := map[string]*html.Node{}
					posts := 0
					wantToken := tc.ret.Token
					if _, valid := businessReturnKey(wantToken); tc.ret.State != businessReturnReady || !valid {
						wantToken = ""
					}
					if tc.kind == "return-unavailable" || tc.kind == "locked" {
						wantToken = ""
					}
					for _, n := range nodes {
						if id := authAttr(n, "id"); id != "" {
							byID[id] = n
						}
						if n.Type != html.ElementNode {
							continue
						}
						if n.Data == "html" && authAttr(n, "data-return-intent") != wantToken {
							t.Error("controlled enhancement token missing or incorrect")
						}
						if n.Data == "form" {
							method := authAttr(n, "method")
							values := url.Values{}
							for _, child := range descendants(n) {
								if child.Data == "input" {
									if name := authAttr(child, "name"); name != "" {
										values.Add(name, authAttr(child, "value"))
									}
								}
							}
							if method == "post" {
								posts++
								u, e := url.Parse(authAttr(n, "action"))
								if e != nil {
									t.Fatal(e)
								}
								if u.IsAbs() || u.RawQuery != "lang="+locale.Value+"&theme="+theme {
									t.Fatal("unsafe POST action", u)
								}
								wantPath, wantCSRF, wantPurpose := "/site/.happy-auth/login", loginCSRF, "login"
								if tc.kind == "session" {
									wantPath, wantPurpose = "/site/.happy-auth/logout", "logout"
									if authAttr(n, "id") == "continue-form" {
										wantPath, wantCSRF, wantPurpose = "/site/.happy-auth/login", continueCSRF, "continue"
									}
								}
								if u.Path != wantPath || values.Get("csrf") != wantCSRF || len(values["csrf"]) != 1 || authAttr(n, "data-auth-purpose") != wantPurpose {
									t.Fatal("purpose/challenge/action mismatch", authAttr(n, "id"), values, u)
								}
								if values.Get("ri") != wantToken || (wantToken != "" && len(values["ri"]) != 1) || (wantToken == "" && len(values["ri"]) != 0) {
									t.Fatal("POST hidden ri mismatch", values)
								}
								if wantPurpose != "login" && (len(values["username"]) != 0 || len(values["password"]) != 0) {
									t.Error("credential inputs in session form")
								}
							} else {
								if method != "get" || authAttr(n, "action") != "/site/.happy-auth/login" {
									t.Error("preference boundary")
								}
								for name := range values {
									if name != "ri" {
										t.Fatal("unexpected GET input", name)
									}
								}
								if values.Get("ri") != wantToken || (wantToken != "" && len(values["ri"]) != 1) || (wantToken == "" && len(values["ri"]) != 0) {
									t.Fatal("GET hidden ri mismatch", values)
								}
							}
						}
						if n.Data == "a" && authAttr(n, "id") == "auth-retry" {
							u, e := url.Parse(authAttr(n, "href"))
							if e != nil {
								t.Fatal(e)
							}
							q := u.Query()
							if u.IsAbs() || u.Path != "/site/.happy-auth/login" || q.Get("ri") != wantToken || q.Get("lang") != locale.Value || q.Get("theme") != theme || len(q) != 2+boolInt(wantToken != "") {
								t.Fatal("unsafe retry", u)
							}
							if tc.kind == "return-unavailable" && authAttr(n, "data-i18n") != "freshRootLogin" {
								t.Error("410 lacks explicit root recovery")
							}
						}
					}
					if posts != tc.posts {
						t.Fatalf("POST count=%d want %d", posts, tc.posts)
					}
					if tc.message != "" && (byID["auth-return-message"] == nil || authAttr(byID["auth-return-message"], "data-i18n") != tc.message) {
						t.Error("missing return guidance", tc.message)
					}
					if tc.kind == "session" && wantToken != "" && byID["continue-form"] == nil {
						t.Error("missing native continue")
					}
					if tc.kind == "session" && wantToken == "" {
						found := false
						for _, n := range nodes {
							if n.Data == "a" && authAttr(n, "href") == "/site/" {
								found = true
							}
						}
						if !found {
							t.Error("root session has no mount entry")
						}
					}
					if tc.kind == "session-expired" && authAttr(byID["auth-heading"], "data-i18n") != "sessionExpiredTitle" {
						t.Error("expired session mapped as credentials")
					}
					if tc.kind == "return-unavailable" && authAttr(byID["auth-heading"], "data-i18n") != "returnUnavailableTitle" {
						t.Error("410 title mapping")
					}
					if tc.kind != "login" && tc.kind != "session" {
						if !authHasAttr(byID["auth-heading"], "autofocus") || authAttr(byID["auth-message"], "role") != "alert" || authAttr(byID["auth-heading"], "aria-describedby") != "auth-description" {
							t.Error("error heading lacks native accessible recovery")
						}
					}
					if tc.kind != "login" && (byID["auth-username"] != nil || byID["auth-password"] != nil) {
						t.Error("error/session credential inputs")
					}
					wantPolicy := "no-referrer"
					if posts > 0 {
						wantPolicy = "strict-origin"
					}
					if w.Header().Get("Referrer-Policy") != wantPolicy {
						t.Error("policy disagrees with actual forms")
					}
					csp := w.Header().Get("Content-Security-Policy")
					if strings.Contains(csp, "unsafe-") || !strings.Contains(csp, "form-action 'self'") {
						t.Error("CSP weakened")
					}
					for _, b := range regexp.MustCompile(`(?s)<(style|script)(?:\s[^>]*)?>(.*?)</(?:style|script)>`).FindAllStringSubmatch(body, -1) {
						sum := sha256.Sum256([]byte(b[2]))
						if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
							t.Error("CSP resource hash missing")
						}
					}
				})
			}
		}
	}
	for _, locale := range businessAuthLocales {
		for _, key := range []string{"returnReady", "returnNotSaved", "returnUnavailableTitle", "returnUnavailableBody", "sessionExpiredTitle", "sessionExpiredBody", "continueOriginal", "continuingOriginal", "freshRootLogin"} {
			if strings.TrimSpace(businessAuthPages.messages[locale.Value][key]) == "" {
				t.Error("missing return translation", locale.Value, key)
			}
		}
	}
}
func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
