package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

const owned115First = "115 样例档案.txt"
const owned115FirstBytes = "exact bytes for the controlled 115 directory\n"
const owned115Second = "115 第二页.txt"
const owned115SecondBytes = "independent second page\n"
const owned115Folder = "owned115-folder"
const owned115Token = "controlled-read-only-bearer"
const owned115RotatedToken = "synthetic-original-rotated-bearer"
const owned115WrongToken = "synthetic-other-account-bearer"

func owned115WriteBearer(h string) bool {
	return h == "Bearer "+owned115Token || h == "Bearer "+owned115RotatedToken
}

type reference115BrowserFixture struct {
	api, content                                    *httptest.Server
	apiCalls, byteCalls, exchanges, issued, pageTwo atomic.Int32
	unavailable, expired, moved, holdRead           atomic.Bool
	wrongAccount, rotateBearer                      atomic.Bool
	metadataEntered, metadataCancelled              chan struct{}
	management                                      atomic.Value
	writeState                                      *owned115WriteState
}

func start115BrowserFixture(t *testing.T, app string, start func(http.Handler) *httptest.Server, writeEnabled bool) *reference115BrowserFixture {
	t.Helper()
	f := &reference115BrowserFixture{metadataEntered: make(chan struct{}, 2), metadataCancelled: make(chan struct{}, 2)}
	f.management.Store(app)
	scope := "owned-directory-read"
	if writeEnabled {
		f.writeState = startOwned115Write(t)
		scope += " owned-directory-create"
	}
	file := func(id string, moved bool) map[string]any {
		name, body := owned115First, owned115FirstBytes
		if id == "Second115" {
			name, body = owned115Second, owned115SecondBytes
		}
		if f.writeState != nil {
			if n, b, ok := f.writeState.extraFile(id); ok {
				name, body = n, b
			}
		}
		parent := owned115Folder
		if moved {
			parent = "another-folder"
		}
		return map[string]any{"id": id, "parent": parent, "name": name, "kind": "binary", "revision": "v1", "size": len(body), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
	}
	f.content = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.writeState != nil && f.writeState.transfer(w, r) {
			return
		}
		f.byteCalls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.URL.RawQuery != "ticket=ReadTicket" {
			t.Error("unexpected byte egress or credential leaked")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/owned115/First115":
			io.WriteString(w, owned115FirstBytes)
		case "/owned115/Second115":
			io.WriteString(w, owned115SecondBytes)
		default:
			if f.writeState != nil {
				if _, b, ok := f.writeState.extraFile(strings.TrimPrefix(r.URL.Path, "/owned115/")); ok {
					io.WriteString(w, b)
					return
				}
			}
			t.Error("unexpected byte lookup")
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.content.Close)
	var mu sync.Mutex
	challenge := ""
	f.api = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			// The browser's own request for the consent page icon is not a provider call.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.apiCalls.Add(1)
		q := r.URL.Query()
		callback := f.management.Load().(string) + cloudstorage.Reference115Callback
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/owned-reference/115/consent":
			if r.Method != "GET" || q.Get("redirect_uri") != callback || q.Get("scope") != scope || q.Get("folder") != owned115Folder ||
				q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 43 || len(q.Get("code_challenge")) != 43 {
				t.Error("reference consent proof not scoped")
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			challenge = q.Get("code_challenge")
			mu.Unlock()
			res := url.Values{"code": {"Owned115Code"}, "state": {q.Get("state")}}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!doctype html><a id="approve-115" href="%s">Confirm test folder</a>`, html.EscapeString(callback+"?"+res.Encode()))
			return
		case "/owned-reference/115/exchange":
			f.exchanges.Add(1)
			if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("folder") != owned115Folder || r.PostForm.Get("callback") != callback || r.PostForm.Get("code") != "Owned115Code" {
				t.Error("invalid owned exchange")
				w.WriteHeader(403)
				return
			}
			sum := sha256.Sum256([]byte(r.PostForm.Get("verifier")))
			mu.Lock()
			want := challenge
			challenge = ""
			mu.Unlock()
			if want != base64.RawURLEncoding.EncodeToString(sum[:]) {
				t.Error("PKCE proof mismatch")
				w.WriteHeader(403)
				return
			}
			account, token := "owned-test-account-A", owned115Token
			if f.wrongAccount.Load() {
				account, token = "owned-test-account-B", owned115WrongToken
			} else if f.rotateBearer.Load() {
				token = owned115RotatedToken
			}
			json.NewEncoder(w).Encode(map[string]any{"folder": owned115Folder, "scope": scope, "token": token, "account": account, "seconds": 120})
			return
		}
		if f.writeState != nil && f.writeState.metadata(w, r, f.content.URL) {
			return
		}
		if r.Method != "GET" || (!owned115WriteBearer(r.Header.Get("Authorization")) && r.Header.Get("Authorization") != "Bearer "+owned115WrongToken) || q.Get("folder") != owned115Folder {
			t.Error("write, wrong directory, or invalid credentials reached reference")
			w.WriteHeader(403)
			return
		}
		if f.expired.Load() {
			w.WriteHeader(401)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/owned-reference/115/") {
		case "list":
			ids := []string{"First115", "Second115"}
			if f.writeState != nil {
				ids = append(ids, f.writeState.ids()...)
			}
			offset, e := strconv.Atoi(q.Get("offset"))
			if e != nil || offset < 0 || offset >= len(ids) {
				t.Error("bad 115 page")
				w.WriteHeader(400)
				return
			}
			if offset == 1 {
				f.pageTwo.Add(1)
				if f.unavailable.Load() {
					w.WriteHeader(503)
					return
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"folder": owned115Folder, "offset": offset, "total": len(ids), "entries": []any{file(ids[offset], false)}})

		case "address", "file":
			id := q.Get("id")
			known := id == "First115" || id == "Second115"
			if f.writeState != nil && !known {
				_, _, known = f.writeState.extraFile(id)
			}
			if !known || q.Get("revision") != "v1" {
				t.Error("unknown identity reached metadata")
				w.WriteHeader(400)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/address") {
				f.issued.Add(1)
				json.NewEncoder(w).Encode(map[string]any{"file": file(id, false), "url": f.content.URL + "/owned115/" + id + "?ticket=ReadTicket"})
			} else if f.holdRead.Load() {
				f.metadataEntered <- struct{}{}
				<-r.Context().Done()
				f.metadataCancelled <- struct{}{}
			} else {
				json.NewEncoder(w).Encode(file(id, f.moved.Load()))
			}
		default:
			t.Error("unexpected mock route")
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.api.Close)
	return f
}

func (f *reference115BrowserFixture) attach(t *testing.T, s *Server) {
	t.Helper()
	f.management.Store(s.origin)
	var write []cloudstorage.Reference115OwnedWriter
	if f.writeState != nil {
		write = append(write, f.writeState.journal)
	}
	if e := s.configure115Reference(strings.Replace(f.api.URL, "127.0.0.1", "localhost", 1), f.content.URL, owned115Folder, f.api.Client().Transport, write...); e != nil {
		t.Fatal(e)
	}
}
