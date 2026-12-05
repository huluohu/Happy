package core

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/text/language"
)

// This owner is deliberately independent of management assets, identity and storage.
//
//go:embed business_auth_ui/*
var businessAuthUI embed.FS

type businessAuthPreferences struct {
	Locale string
	Theme  string
}
type businessAuthOption struct{ Value, Label string }

var businessAuthLocales = []businessAuthOption{{"zh-Hans", "简体中文"}, {"zh-Hant", "繁體中文"}, {"lzh-Hant", "文言"}, {"en", "English"}, {"fr", "Français"}, {"eo", "Esperanto"}}
var businessAuthThemes = []string{"molin", "jize", "cangqiu", "yaolu"}

func businessAuthLocaleAllowed(s string) bool {
	for _, l := range businessAuthLocales {
		if l.Value == s {
			return true
		}
	}
	return false
}
func businessAuthThemeAllowed(s string) bool {
	if s == "system" {
		return true
	}
	for _, t := range businessAuthThemes {
		if t == s {
			return true
		}
	}
	return false
}
func normalizeBusinessAuthPreferences(p businessAuthPreferences) businessAuthPreferences {
	if !businessAuthLocaleAllowed(p.Locale) {
		p.Locale = "en"
	}
	if !businessAuthThemeAllowed(p.Theme) {
		p.Theme = "system"
	}
	return p
}

var businessAuthQuality = regexp.MustCompile(`^(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)$`)

func businessAuthWeight(raw string) (float64, bool) {
	if !businessAuthQuality.MatchString(raw) {
		return 0, false
	}
	q, e := strconv.ParseFloat(raw, 64)
	return q, e == nil && q > 0 && q <= 1
}

// Quoted media parameters may contain commas or semicolons. They are not new
// media ranges, and an unterminated quoted field is never an HTML opt-in.
func businessAuthHeaderParts(raw string, separator byte) []string {
	var parts []string
	start, quoted, escaped := 0, false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if quoted && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if c == separator && !quoted {
			parts = append(parts, raw[start:i])
			start = i + 1
		}
	}
	if quoted || escaped {
		return nil
	}
	return append(parts, raw[start:])
}
func businessAuthWantsHTML(r *http.Request) bool {
	for _, field := range r.Header.Values("Accept") {
		for _, part := range businessAuthHeaderParts(field, ',') {
			media, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil || media != "text/html" {
				continue
			}
			valid, seenQ := true, false
			for _, param := range businessAuthHeaderParts(part, ';')[1:] {
				pair := strings.SplitN(strings.TrimSpace(param), "=", 2)
				if len(pair) == 2 && strings.EqualFold(strings.TrimSpace(pair[0]), "q") {
					if _, ok := businessAuthWeight(pair[1]); !ok || seenQ || !strings.EqualFold(pair[0], "q") {
						valid = false
					}
					seenQ = true
				}
			}
			if valid {
				return true
			}
		}
	}
	return false
}

func businessAuthLanguage(raw string) string {
	if strings.EqualFold(raw, "lzh-Hant") {
		return "lzh-Hant"
	}
	tag, e := language.Parse(raw)
	if e != nil {
		return ""
	}
	base, script, region := tag.Raw()
	switch base.String() {
	case "en", "fr", "eo":
		return base.String()
	case "zh":
		// Only a parsed script, never a private-use subtag, outranks the region.
		switch script.String() {
		case "Hant":
			return "zh-Hant"
		case "Hans":
			return "zh-Hans"
		}
		switch region.String() {
		case "TW", "HK", "MO":
			return "zh-Hant"
		}
		return "zh-Hans"
	}
	return ""
}
func businessAuthAcceptLanguage(r *http.Request) string {
	fields := r.Header.Values("Accept-Language")
	length := 0
	for _, field := range fields {
		length += len(field) + 1
		if length > 1025 {
			return "en"
		}
	}
	type choice struct {
		locale string
		weight float64
	}
	choices := []choice{}
	ranges := strings.Split(strings.Join(fields, ","), ",")
	if len(ranges) > 16 {
		ranges = ranges[:16]
	}
	for _, item := range ranges {
		parts := strings.Split(strings.TrimSpace(item), ";")
		if len(parts) > 2 {
			continue
		}
		q := 1.0
		if len(parts) == 2 {
			pair := strings.SplitN(strings.TrimSpace(parts[1]), "=", 2)
			if len(pair) != 2 || !strings.EqualFold(pair[0], "q") {
				continue
			}
			var ok bool
			q, ok = businessAuthWeight(pair[1])
			if !ok {
				continue
			}
		}
		if locale := businessAuthLanguage(strings.TrimSpace(parts[0])); locale != "" {
			choices = append(choices, choice{locale, q})
		}
	}
	sort.SliceStable(choices, func(i, j int) bool { return choices[i].weight > choices[j].weight })
	if len(choices) > 0 {
		return choices[0].locale
	}
	return "en"
}
func businessAuthPreferencesFor(r *http.Request, authEndpoint bool) businessAuthPreferences {
	p := businessAuthPreferences{Locale: businessAuthAcceptLanguage(r), Theme: "system"}
	if !authEndpoint || len(r.URL.RawQuery) > 256 {
		return p
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return p
	}
	if values := q["lang"]; len(values) == 1 && businessAuthLocaleAllowed(values[0]) {
		p.Locale = values[0]
	}
	if values := q["theme"]; len(values) == 1 && businessAuthThemeAllowed(values[0]) {
		p.Theme = values[0]
	}
	return p
}
func businessAuthPageURL(s Spec, logout bool, prefs businessAuthPreferences, ret businessReturnPage) string {
	p := normalizeBusinessAuthPreferences(prefs)
	endpoint := "login"
	if logout {
		endpoint = "logout"
	}
	q := url.Values{"lang": {p.Locale}, "theme": {p.Theme}}
	if _, ok := businessReturnKey(ret.Token); !logout && ret.State == businessReturnReady && ok {
		q.Set("ri", ret.Token)
	}
	return businessMount(s) + ".happy-auth/" + endpoint + "?" + q.Encode()
}

type businessAuthPageResources struct {
	page            *template.Template
	css             template.CSS
	js, data        template.JS
	csp             string
	messages, names map[string]map[string]string
}

func loadBusinessAuthPageResources() businessAuthPageResources {
	read := func(name string) []byte {
		b, e := businessAuthUI.ReadFile("business_auth_ui/" + name)
		if e != nil {
			panic(e)
		}
		return b
	}
	parse := func(name string) map[string]map[string]string {
		var m map[string]map[string]string
		if e := json.Unmarshal(read(name), &m); e != nil {
			panic(e)
		}
		return m
	}
	messages, names := parse("messages.json"), parse("theme-names.generated.json")
	// Encode the controlled catalog with HTML-safe JSON. No request value enters it.
	data, e := json.Marshal(map[string]any{"messages": messages, "names": names})
	if e != nil {
		panic(e)
	}
	css := append(read("theme.generated.css"), read("page.css")...)
	js := read("page.js")
	hash := func(b []byte) string {
		sum := sha256.Sum256(b)
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	return businessAuthPageResources{page: template.Must(template.New("business-auth").Parse(string(read("page.html")))), css: template.CSS(css), js: template.JS(js), data: template.JS(data), messages: messages, names: names, csp: "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; style-src " + hash(css) + "; script-src " + hash(js) + " " + hash(data)}
}

var businessAuthPages = loadBusinessAuthPageResources()

func renderBusinessAuthPage(w http.ResponseWriter, r *http.Request, s Spec, kind, code, csrf, continueCSRF string, status int, prefs businessAuthPreferences, ret businessReturnPage) {
	switch kind {
	case "login", "session", "required", "credentials", "forbidden", "busy", "locked", "return-unavailable", "session-expired":
	default:
		kind, code, status = "locked", "business_auth_locked", 503
	}
	switch code {
	case "", "business_auth_required", "business_auth_forbidden", "business_auth_busy", "business_auth_locked", "business_auth_return_unavailable":
	default:
		code = "business_auth_locked"
	}
	if _, ok := businessReturnKey(ret.Token); ret.State != businessReturnReady || !ok {
		ret.Token = ""
	}
	if kind == "return-unavailable" || kind == "locked" {
		ret = businessReturnPage{State: businessReturnUnavailable}
	}
	titleKey, bodyKey := kind+"Title", kind+"Body"
	switch kind {
	case "return-unavailable":
		titleKey, bodyKey = "returnUnavailableTitle", "returnUnavailableBody"
	case "session-expired":
		titleKey, bodyKey = "sessionExpiredTitle", "sessionExpiredBody"
	}
	prefs = normalizeBusinessAuthPreferences(prefs)
	themes := make([]businessAuthOption, 0, 4)
	for _, v := range businessAuthThemes {
		themes = append(themes, businessAuthOption{v, businessAuthPages.names[prefs.Locale][v]})
	}
	loginPath := businessMount(s) + ".happy-auth/login"
	authPath := loginPath
	if kind == "session" {
		authPath = businessMount(s) + ".happy-auth/logout"
	}
	model := struct {
		Return                                                                            businessReturnPage
		ContinueCSRF, ContinueAction, ReturnMessageKey, RecoveryKey                       string
		Prefs                                                                             businessAuthPreferences
		Kind, Code, CSRF, TitleKey, BodyKey, Mount, Action, AuthPath, LoginURL, LoginPath string
		Messages                                                                          map[string]string
		Locales, Themes                                                                   []businessAuthOption
		CSS                                                                               template.CSS
		JS, Data                                                                          template.JS
	}{
		Prefs: prefs, Kind: kind, Code: code, CSRF: csrf, Return: ret, ContinueCSRF: continueCSRF,
		ContinueAction: businessAuthPageURL(s, false, prefs, businessReturnPage{}), RecoveryKey: "freshForm",
		TitleKey: titleKey, BodyKey: bodyKey, Mount: businessMount(s),
		Action: businessAuthPageURL(s, kind == "session", prefs, businessReturnPage{}), AuthPath: authPath,
		LoginURL: businessAuthPageURL(s, false, prefs, ret), LoginPath: loginPath,
		Messages: businessAuthPages.messages[prefs.Locale], Locales: businessAuthLocales, Themes: themes,
		CSS: businessAuthPages.css, JS: businessAuthPages.js, Data: businessAuthPages.data,
	}
	if ret.Token != "" {
		model.ReturnMessageKey = "returnReady"
	} else if ret.State == businessReturnUnavailable && kind == "required" {
		model.ReturnMessageKey = "returnNotSaved"
	}
	if kind == "return-unavailable" || model.ReturnMessageKey == "returnNotSaved" {
		model.RecoveryKey = "freshRootLogin"
	}
	var body bytes.Buffer
	if e := businessAuthPages.page.Execute(&body, model); e != nil {
		http.Error(w, "business_auth_locked", 503)
		return
	}
	authCache(w.Header())
	mergeAuthVary(w.Header(), "Accept-Language")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", prefs.Locale)
	w.Header().Set("Content-Security-Policy", businessAuthPages.csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if kind == "login" || kind == "session" {
		// Native same-origin POST needs a non-null Origin, without disclosing a path or query.
		w.Header().Set("Referrer-Policy", "strict-origin")
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

// Only the error representation changes. Status, authentication authority and
// request consumption remain with the original gate and POST lifecycle.
func writeBusinessAuthError(w http.ResponseWriter, r *http.Request, s Spec, code string, status int, authEndpoint bool, ret businessReturnPage) {
	authCache(w.Header())
	if code == "business_auth_busy" && status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	kind := ""
	switch {
	case code == "business_auth_required" && status == 401:
		kind = "required"
		if authEndpoint && r.Method == http.MethodPost {
			kind = "credentials"
		}
	case code == "business_auth_return_unavailable" && status == 410:
		kind = "return-unavailable"
	case code == "business_auth_forbidden" && status == 403:
		kind = "forbidden"
	case code == "business_auth_busy" && (status == 429 || status == 503):
		kind = "busy"
	case code == "business_auth_locked" && status == 503:
		kind = "locked"
	}
	negotiable := s.HTTPAuth != nil && s.HTTPAuth.Mode == "session" && r.TLS != nil && kind != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead || authEndpoint && r.Method == http.MethodPost)
	if negotiable {
		mergeAuthVary(w.Header(), "Accept", "Accept-Language")
		if businessAuthWantsHTML(r) {
			renderBusinessAuthPage(w, r, s, kind, code, "", "", status, businessAuthPreferencesFor(r, authEndpoint), ret)
			return
		}
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		return
	}
	http.Error(w, code, status)
}
