//go:build visitor_return_browser

package core

// This fixture exposes the unmodified embedded renderer over owned loopback HTTP.
// The receiver records native form mechanics. It never authenticates, sets a
// session cookie, redirects to a target, or invokes the product gate. A configured
// error/expiry page is presentation evidence, not proof of the corresponding
// product transition. Real TLS/runtime journeys belong to separate tests.
import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const visitorBrowserClass = "actual-renderer/synthetic-http-receiver; no authentication or target continuation"

type visitorBrowserCommand struct {
	ID       int    `json:"id"`
	Op       string `json:"op"`
	Scenario string `json:"scenario"`
	Kind     string `json:"kind"`
	State    string `json:"state"`
	PostKind string `json:"postKind"`
	Hold     bool   `json:"hold"`
	Drop     bool   `json:"drop"`
}

type visitorBrowserReceipt struct {
	Method, Path, Origin, Referer, ContentType              string
	ArrivedAt, Connection, BodySHA256, CSRFSHA256, RISHA256 string
	ReceiptOrdinal                                          int
	Fields                                                  []string
	CSRFMatches, RIMatches, ExpectedFields                  bool
	UsernamePresent, PasswordPresent                        bool
	UsernameNonempty, PasswordNonempty                      bool
	Purpose                                                 string
	ResponseStatus                                          int
	ResponseDropped                                         bool
}

type visitorBrowserChallenge struct{ purpose, ri string }
type visitorBrowserScenario struct {
	kind, postKind, token string
	state                 businessReturnState
	challenges            map[string]visitorBrowserChallenge
	receipts              []visitorBrowserReceipt
	gets                  int
	hold                  chan struct{}
	drop                  bool
}

func visitorBrowserPageStatus(kind string) (string, int, bool) {
	switch kind {
	case "login", "session":
		return "", 200, true
	case "required", "credentials", "session-expired":
		return "business_auth_required", 401, true
	case "forbidden":
		return "business_auth_forbidden", 403, true
	case "busy":
		return "business_auth_busy", 503, true
	case "locked":
		return "business_auth_locked", 503, true
	case "return-unavailable":
		return "business_auth_return_unavailable", 410, true
	default:
		return "", 0, false
	}
}

func TestVisitorReturnBrowserFixture(t *testing.T) {
	if os.Getenv("HAPPY_VISITOR_RETURN_BROWSER") != "1" {
		t.Skip("explicit opt-in required for owned browser fixture")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + listener.Addr().String()
	var mu sync.Mutex
	scenarios := make(map[string]*visitorBrowserScenario)
	namePattern := regexp.MustCompile(`^[a-z0-9-]{1,48}$`)
	token := func() string {
		var raw [24]byte
		if _, err := rand.Read(raw[:]); err != nil {
			panic(err)
		}
		return hex.EncodeToString(raw[:])
	}
	emit := func(v any) { _ = json.NewEncoder(os.Stdout).Encode(v) }
	server := &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrivedAt := time.Now().UTC().Format(time.RFC3339Nano)
		if r.Host != listener.Addr().String() || r.TLS != nil {
			http.Error(w, "fixture_scope", 400)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) < 3 || parts[0] != "case" || !namePattern.MatchString(parts[1]) {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		sc := scenarios[parts[1]]
		if sc == nil {
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		spec := Spec{HTTPPathPrefix: "/case/" + parts[1]}
		base := businessMount(spec)
		login, logout := base+".happy-auth/login", base+".happy-auth/logout"
		kind, postKind, drop, hold := sc.kind, sc.postKind, sc.drop, sc.hold
		ret := businessReturnPage{Token: sc.token, State: sc.state}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == login || r.URL.Path == base+"entry") {
			sc.gets++
			csrf, continuation := "", ""
			// These are only rendering inputs. Bounded matching catches broken form
			// fields without impersonating the production challenge/session state.
			if len(sc.challenges) > 120 {
				mu.Unlock()
				http.Error(w, "fixture_challenge_capacity", 503)
				return
			}
			if kind == "login" || kind == "session" {
				csrf = token()
				purpose := "login"
				if kind == "session" {
					purpose = "logout"
				}
				sc.challenges[csrf] = visitorBrowserChallenge{purpose, ret.Token}
				if kind == "session" && ret.State == businessReturnReady {
					continuation = token()
					sc.challenges[continuation] = visitorBrowserChallenge{"continue", ret.Token}
				}
			}
			mu.Unlock()
			code, status, _ := visitorBrowserPageStatus(kind)
			renderBusinessAuthPage(w, r, spec, kind, code, csrf, continuation, status, businessAuthPreferencesFor(r, true), ret)
			return
		}
		mu.Unlock()
		if r.Method != http.MethodPost || (r.URL.Path != login && r.URL.Path != logout) {
			http.NotFound(w, r)
			return
		}
		// Only the receiver's own HTTP origin is accepted. Production HTTPS
		// Origin/CSRF rules are not called, altered, or claimed to be tested here.
		if r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			http.Error(w, "synthetic_receiver_origin_or_type", 403)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		if err != nil {
			http.Error(w, "synthetic_receiver_body_limit", 400)
			return
		}
		defer clear(body)
		form, err := url.ParseQuery(string(body))
		if err != nil {
			http.Error(w, "synthetic_receiver_encoding", 400)
			return
		}
		defer clear(form)
		mu.Lock()
		challenge, found := sc.challenges[form.Get("csrf")]
		receipt := visitorBrowserReceipt{ArrivedAt: arrivedAt, Connection: r.RemoteAddr, BodySHA256: fmt.Sprintf("%x", sha256.Sum256(body)), CSRFSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(form.Get("csrf")))), RISHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(form.Get("ri")))), ReceiptOrdinal: len(sc.receipts) + 1, Method: r.Method, Path: r.URL.Path, Origin: r.Header.Get("Origin"), Referer: r.Header.Get("Referer"), ContentType: r.Header.Get("Content-Type"), CSRFMatches: found && len(form["csrf"]) == 1, RIMatches: found && form.Get("ri") == challenge.ri && ((challenge.ri == "" && len(form["ri"]) == 0) || (challenge.ri != "" && len(form["ri"]) == 1)), ExpectedFields: true, Purpose: challenge.purpose, UsernamePresent: len(form["username"]) == 1, PasswordPresent: len(form["password"]) == 1, UsernameNonempty: form.Get("username") != "", PasswordNonempty: form.Get("password") != "", ResponseDropped: drop}
		for field, values := range form {
			receipt.Fields = append(receipt.Fields, field)
			if len(values) != 1 || (field != "csrf" && field != "ri" && !(challenge.purpose == "login" && (field == "username" || field == "password"))) {
				receipt.ExpectedFields = false
			}
		}
		sort.Strings(receipt.Fields)
		if (challenge.purpose == "logout") != (r.URL.Path == logout) || r.URL.Query().Has("ri") {
			receipt.ExpectedFields = false
		}
		code, status, _ := visitorBrowserPageStatus(postKind)
		if !receipt.CSRFMatches || !receipt.RIMatches || !receipt.ExpectedFields {
			status = 422
		}
		if drop {
			receipt.ResponseStatus = 0
		} else {
			receipt.ResponseStatus = status
		}
		sc.receipts = append(sc.receipts, receipt)
		mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
				http.Error(w, "fixture_hold_timeout", 504)
				return
			}
		}
		if drop {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		if status == 422 {
			http.Error(w, "synthetic_receiver_form_mismatch", status)
			return
		}
		renderBusinessAuthPage(w, r, spec, postKind, code, "", "", status, businessAuthPreferencesFor(r, true), ret)
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	defer func() {
		mu.Lock()
		for _, sc := range scenarios {
			if sc.hold != nil {
				close(sc.hold)
				sc.hold = nil
			}
		}
		mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			t.Error(err)
		}
		if err := <-serveDone; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	hashes := map[string]string{}
	entries, err := businessAuthUI.ReadDir("business_auth_ui")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatal("unexpected embedded resource directory")
		}
		name := "business_auth_ui/" + entry.Name()
		data, err := businessAuthUI.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		hashes["internal/core/"+name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	emit(map[string]any{"ready": true, "origin": origin, "fixtureClass": visitorBrowserClass, "goVersion": runtime.Version(), "embeddedSHA256": hashes, "productAuthentication": false, "targetContinuation": false})
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var c visitorBrowserCommand
		if err := json.Unmarshal(scanner.Bytes(), &c); err != nil {
			emit(map[string]any{"error": "invalid command"})
			continue
		}
		reply := map[string]any{"id": c.ID}
		mu.Lock()
		switch c.Op {
		case "configure":
			_, _, validKind := visitorBrowserPageStatus(c.Kind)
			_, _, validPost := visitorBrowserPageStatus(c.PostKind)
			if !namePattern.MatchString(c.Scenario) || !validKind || !validPost || c.PostKind == "login" || c.PostKind == "session" || len(scenarios) >= 256 {
				reply["error"] = "invalid or excessive fixture scenario"
				break
			}
			if old := scenarios[c.Scenario]; old != nil {
				reply["error"] = "scenario already exists; use render to change presentation"
				break
			}
			sc := &visitorBrowserScenario{kind: c.Kind, postKind: c.PostKind, challenges: make(map[string]visitorBrowserChallenge), drop: c.Drop}
			switch c.State {
			case "ready":
				sc.state, sc.token = businessReturnReady, token()
			case "unavailable":
				sc.state = businessReturnUnavailable
			case "none":
			default:
				reply["error"] = "invalid return state"
			}
			if reply["error"] != nil {
				break
			}
			if c.Hold {
				sc.hold = make(chan struct{})
			}
			scenarios[c.Scenario] = sc
			reply["ri"] = sc.token // Synthetic fixture input, never a real bearer.
			reply["loginPath"] = "/case/" + c.Scenario + "/.happy-auth/login"
			reply["entryPath"] = "/case/" + c.Scenario + "/entry"
		case "render":
			sc := scenarios[c.Scenario]
			_, _, valid := visitorBrowserPageStatus(c.Kind)
			if sc == nil || !valid {
				reply["error"] = "invalid presentation"
			} else {
				sc.kind = c.Kind
				if c.PostKind != "" {
					_, _, validPost := visitorBrowserPageStatus(c.PostKind)
					if validPost && c.PostKind != "login" && c.PostKind != "session" {
						sc.postKind = c.PostKind
					} else {
						reply["error"] = "invalid post presentation"
					}
				}
			}
		case "stats":
			if sc := scenarios[c.Scenario]; sc != nil {
				reply["posts"], reply["gets"], reply["receipts"] = len(sc.receipts), sc.gets, append([]visitorBrowserReceipt{}, sc.receipts...)
			} else {
				reply["error"] = "unknown scenario"
			}
		case "release":
			if sc := scenarios[c.Scenario]; sc != nil && sc.hold != nil {
				close(sc.hold)
				sc.hold = nil
			}
		case "stop":
			mu.Unlock()
			emit(reply)
			return
		default:
			reply["error"] = "unknown operation"
		}
		mu.Unlock()
		emit(reply)
	}
	if err := scanner.Err(); err != nil {
		t.Error(err)
	}
}
