package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type acmeHTTPFixture struct {
	*fileServerFixture
	cap       *core.ACMEInstallation
	vault     *core.ACMEVault
	draft     core.ACMEDraft
	vaultPath string
}

func (f *acmeHTTPFixture) command(t *testing.T, path, body string, edit func(*http.Request)) fileHTTPReply {
	t.Helper()
	r, e := http.NewRequest("POST", f.ts.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", f.ts.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Happy-Session", f.stamp)
	r.AddCookie(f.cookie)
	// Obtain the exact current owner stamp through the ordinary authenticated state.
	state := f.call(t, "GET", "/api/state", nil, "")
	var scope struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &scope) == nil {
		r.Header.Set("X-Happy-Owner", scope.OwnerStamp)
	}
	if edit != nil {
		edit(r)
	}
	return f.send(t, r)
}
func acmeHTTPSFixture(t *testing.T, wraps ...func(http.Handler) http.Handler) *acmeHTTPFixture {
	t.Helper()
	base := enrolledFixture(t, identity.Account{Username: "http-viewer", DisplayName: "Viewer", Role: "viewer"}, identity.Account{Username: "http-other-owner", DisplayName: "Other", Role: "owner"}, identity.Account{Username: "http-scoped-owner", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"challenge-source"}})
	p, e := base.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "native-install-binding-only")
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	vaultPath := filepath.Join(dir, "vault")
	masterDir := filepath.Join(dir, "master")
	for _, path := range []string{vaultPath, masterDir} {
		if e = os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		t.Fatal(e)
	}
	encoded := base64.RawStdEncoding.EncodeToString(key)
	clear(key)
	var raw []byte
	// Canonical native input uses declared field order, never map order guessing.
	raw = []byte(`{"version":1,"key":"` + encoded + `"}`)
	master := filepath.Join(masterDir, "master.json")
	if e = os.WriteFile(master, raw, 0600); e != nil {
		t.Fatal(e)
	}
	clear(raw)
	binding := core.ACMEVaultBinding{Owner: p.Actor, Epoch: 1}
	v, e := core.CreateACMEVault(vaultPath, master, binding)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Close)
	account, e := v.Stage(binding, "account")
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := v.Stage(binding, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	cert, _, _ := dockerHTTPTLSFixture(t)
	// Explicit canonical native operator configuration; no path enters HTTP.
	input := struct {
		Version               int                   `json:"version"`
		ID                    string                `json:"id"`
		IssuerID              string                `json:"issuerId"`
		AccountID             string                `json:"accountId"`
		SourceService         string                `json:"sourceService"`
		IdentityEpoch         string                `json:"identityEpoch"`
		Binding               core.ACMEVaultBinding `json:"binding"`
		Account               core.ACMEVaultRef     `json:"account"`
		Leaves                []core.ACMEVaultRef   `json:"leaves"`
		DirectoryURL          string                `json:"directoryURL"`
		Address               string                `json:"address"`
		TermsURL              string                `json:"termsURL"`
		TransportCertificates [][]byte              `json:"transportCertificates"`
		IssuerCertificates    [][]byte              `json:"issuerCertificates"`
	}{1, "http-install", "http-issuer", "http-account", "challenge-source", p.IdentityEpoch, binding, account, []core.ACMEVaultRef{leaf}, "https://issuer.test:18443/directory", "127.0.0.1:18443", "https://issuer.test:18443/terms", [][]byte{cert.Certificate[1]}, [][]byte{cert.Certificate[1]}}
	raw, e = json.Marshal(input)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "native.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cap, e := core.OpenACMEInstallation(path, v)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(cap.Close)
	ts := httptest.NewUnstartedServer(nil)
	s, e := NewWithOriginAndACME(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil, []*core.ACMEInstallation{cap})
	if e != nil {
		t.Fatal(e)
	}
	ts.Config.Handler = s
	if len(wraps) > 0 {
		ts.Config.Handler = wraps[0](s)
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}, cap: cap, vault: v, vaultPath: vaultPath, draft: core.ACMEDraft{Operation: "acme.issue", Installation: input.ID, Account: input.AccountID, SourceService: input.SourceService, LeafID: leaf.ID, CertificateName: "issued-public", Names: []string{"example.test"}, AcceptTerms: true}}
	t.Cleanup(base.gateway.Close)
	f.login(t, "fixture-owner")
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	source := core.Spec{Kind: "http", Name: input.SourceService, Listen: address, HTTPHost: net.JoinHostPort("example.test", strings.Split(address, ":")[1]), Enabled: true, HTTPAction: "text", HTTPText: &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "owned challenge source"}}
	r := f.json(t, "/api/preview", source)
	var plan core.Plan
	if r.status != 200 || json.Unmarshal(r.body, &plan) != nil {
		t.Fatal("source preview", r.status, string(r.body))
	}
	r = f.json(t, "/api/execute", map[string]any{"planId": plan.ID, "key": core.NewID(), "confirm": true})
	if r.status != 200 {
		t.Fatal("source execute", r.status, string(r.body))
	}
	return f
}
func TestACMEHTTPNativeCatalogExplicitInstallAndPurePreview(t *testing.T) {
	f := acmeHTTPSFixture(t)
	response := f.command(t, "/api/acme/status", `{}`, nil)
	var status ACMEHTTPStatus
	if response.status != 200 || json.Unmarshal(response.body, &status) != nil || status.State.Runtime != "off" || len(status.Installations) != 1 || status.State.ExecutionAvailable {
		t.Fatal(response.status, string(response.body))
	}
	if r := f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":false}`, nil); r.status != 400 {
		t.Fatal("confirmation bypass", r.status)
	}
	response = f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil)
	if response.status != 200 {
		t.Fatal(response.status, string(response.body))
	}
	state := f.call(t, "GET", "/api/state", nil, "").body
	before, _ := os.ReadFile(filepath.Join(f.vaultPath, "vault.json"))
	journal, _ := os.ReadFile(filepath.Join(f.vaultPath, "vault.journal"))
	raw, _ := json.Marshal(f.draft)
	response = f.command(t, "/api/acme/preview", string(raw), nil)
	var review core.ACMEReview
	if response.status != 200 || json.Unmarshal(response.body, &review) != nil || review.Executable || review.BlockedReason != "durable_issuer_uninstalled" || review.LeafID != f.draft.LeafID {
		t.Fatal(response.status, string(response.body))
	}
	after, _ := os.ReadFile(filepath.Join(f.vaultPath, "vault.json"))
	jAfter, _ := os.ReadFile(filepath.Join(f.vaultPath, "vault.journal"))
	if !bytes.Equal(before, after) || !bytes.Equal(journal, jAfter) || !bytes.Equal(state, f.call(t, "GET", "/api/state", nil, "").body) {
		t.Fatal("HTTP preview mutated state or vault")
	}
	for _, path := range []string{"/api/acme/execute", "/api/acme/receipt", "/api/acme/result"} {
		if r := f.command(t, path, `{}`, nil); r.status != 404 {
			t.Fatal("fake execution/result route", path, r.status)
		}
	}
	if bytes.Contains(response.body, []byte(f.vaultPath)) || bytes.Contains(response.body, []byte("127.0.0.1:18443")) {
		t.Fatal("private native input leaked")
	}
}
func TestACMEHTTPClosedInputTransportAndOtherIdentity(t *testing.T) {
	f := acmeHTTPSFixture(t)
	for _, body := range []string{`null`, `[]`, `{} {}`, `{"installation":"http-install","confirm":true,"confirm":true}`, `{"Installation":"http-install","confirm":true}`, `{"installation":null,"confirm":true}`, `{"installation":"http-install","confirm":true,"path":"/private"}`, `{"installation":"http-install","confirm":true,"master":"secret"}`, `{"installation":"http-install","confirm":true,"directoryURL":"https://outside.invalid"}`} {
		if r := f.command(t, "/api/acme/install", body, nil); r.status != 400 {
			t.Fatal("closed input accepted", body, r.status)
		}
	}
	for _, edit := range []func(*http.Request){func(r *http.Request) { r.Host = "other.test" }, func(r *http.Request) { r.Header.Set("Origin", "https://other.test") }, func(r *http.Request) { r.Header.Add("Origin", f.ts.URL) }, func(r *http.Request) { r.Header.Del("X-Happy-Owner") }, func(r *http.Request) { r.Header.Set("X-Happy-Session", "wrong-session-stamp") }} {
		r := f.command(t, "/api/acme/status", `{}`, edit)
		if r.status != 401 && r.status != 403 {
			t.Fatal("transport/stamp accepted", r.status)
		}
	}
	for _, name := range []string{"http-viewer", "http-other-owner", "http-scoped-owner"} {
		f.login(t, name)
		r := f.command(t, "/api/acme/status", `{}`, nil)
		if name != "http-other-owner" {
			if r.status != 403 {
				t.Fatal("nonowner status", name, r.status)
			}
		} else {
			var v ACMEHTTPStatus
			if r.status != 200 || json.Unmarshal(r.body, &v) != nil || len(v.Installations) != 0 {
				t.Fatal("other owner enumerated native catalog", r.status, string(r.body))
			}
		}
		if r = f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil); r.status != 403 && r.status != 404 {
			t.Fatal("other identity installed", name, r.status)
		}
	}
	f.login(t, "fixture-owner")
	plain := httptest.NewServer(f.s)
	defer plain.Close()
	r, _ := http.NewRequest("POST", plain.URL+"/api/acme/status", strings.NewReader(`{}`))
	r.Host = f.s.host
	r.Header.Set("Origin", f.ts.URL)
	res, e := plain.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("plaintext accepted")
	}
}
func TestACMEHTTPConstructorRejectsEmptyDuplicateClosedCapability(t *testing.T) {
	f := acmeHTTPSFixture(t)
	for _, caps := range [][]*core.ACMEInstallation{{nil}, {f.cap, f.cap}, {new(core.ACMEInstallation)}} {
		if _, e := NewWithOriginAndACME(f.s.gateway, "unused", f.ts.URL, nil, caps); e == nil {
			t.Fatal("invalid native injection")
		}
	}
	f.cap.Close()
	if _, e := NewWithOriginAndACME(f.s.gateway, "unused", f.ts.URL, nil, []*core.ACMEInstallation{f.cap}); e == nil {
		t.Fatal("closed native capability")
	}
}

func TestACMEHTTPUnknownNativeIDDoesNotEnumerateOtherOwner(t *testing.T) {
	f := acmeHTTPSFixture(t)
	f.login(t, "http-other-owner")
	known := f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil)
	unknown := f.command(t, "/api/acme/install", `{"installation":"not-an-installation","confirm":true}`, nil)
	if known.status != 404 || unknown.status != 404 || !bytes.Equal(known.body, unknown.body) {
		t.Fatal("native catalog identity oracle", known.status, unknown.status, string(known.body), string(unknown.body))
	}
}
func TestACMEHTTPNewSessionCannotReuseOriginalInstalledScope(t *testing.T) {
	f := acmeHTTPSFixture(t)
	if r := f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	f.login(t, "fixture-owner")
	raw, _ := json.Marshal(f.draft)
	r := f.command(t, "/api/acme/preview", string(raw), nil)
	if r.status != 409 {
		t.Fatal("new session inherited installation", r.status, string(r.body))
	}
	r = f.command(t, "/api/acme/status", `{}`, nil)
	var status ACMEHTTPStatus
	if r.status != 200 || json.Unmarshal(r.body, &status) != nil || status.State.Available || status.State.ExecutionAvailable || len(status.Installations) != 0 {
		t.Fatal("new session inherited native capability", r.status, string(r.body))
	}
}

type acmeObservedBody struct {
	io.ReadCloser
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *acmeObservedBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.release })
	return b.ReadCloser.Read(p)
}
func TestACMEHTTPLogoutDuringBodyCannotBindInstallation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	f := acmeHTTPSFixture(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/acme/install" && r.Header.Get("X-Owned-Review-Slow") == "1" {
				r.Body = &acmeObservedBody{ReadCloser: r.Body, entered: entered, release: release}
			}
			next.ServeHTTP(w, r)
		})
	})
	state := f.call(t, "GET", "/api/state", nil, "")
	var scope struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &scope) != nil {
		t.Fatal("scope")
	}
	r, _ := http.NewRequest("POST", f.ts.URL+"/api/acme/install", strings.NewReader(`{"installation":"http-install","confirm":true}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.ts.URL)
	r.Header.Set("X-Happy-Owner", scope.OwnerStamp)
	r.Header.Set("X-Happy-Session", f.stamp)
	r.Header.Set("X-Owned-Review-Slow", "1")
	r.AddCookie(f.cookie)
	done := make(chan int, 1)
	errs := make(chan error, 1)
	go func() {
		res, e := f.ts.Client().Do(r)
		if e != nil {
			errs <- e
			return
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		done <- res.StatusCode
	}()
	select {
	case <-entered:
	case e := <-errs:
		t.Fatal(e)
	case <-time.After(3 * time.Second):
		t.Fatal("request missed actual read barrier")
	}
	if reply := f.json(t, "/api/logout", map[string]any{}); reply.status != 200 {
		t.Fatal("logout", reply.status, string(reply.body))
	}
	once.Do(func() { close(release) })
	select {
	case status := <-done:
		if status != 401 {
			t.Fatal("retired session bound native capability", status)
		}
	case e := <-errs:
		t.Fatal(e)
	case <-time.After(3 * time.Second):
		t.Fatal("retired request did not finish")
	}
	f.login(t, "fixture-owner")
	reply := f.command(t, "/api/acme/status", `{}`, nil)
	var status ACMEHTTPStatus
	if reply.status != 200 || json.Unmarshal(reply.body, &status) != nil || status.State.Runtime != "off" || status.State.Available || len(status.Installations) != 1 {
		t.Fatal("cancelled/retired body consumed native cap", reply.status, string(reply.body))
	}
}
