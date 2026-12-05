package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/onedrive"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
)

type ownedDriveProcess struct {
	Management, Provider, Content               string
	State, CA, Certificate, PrivateKey, Journal string
	Schedule                                    bool
	PairAnchor                                  string
}
type ownedDriveTransport func(*http.Request) (*http.Response, error)

func (f ownedDriveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func ownedDriveLocal(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() != "localhost" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("not a fixture loopback origin")
	}
	return u, nil
}
func TestOwnedOneDriveBrowserServerProcess(t *testing.T) {
	path := os.Getenv("HAPPY_TEST_OWNED_ONEDRIVE_PROCESS")
	if path == "" {
		t.Skip("owned fixture subprocess")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var spec ownedDriveProcess
	if e = json.Unmarshal(data, &spec); e != nil {
		t.Fatal(e)
	}
	for _, x := range []string{spec.Management, spec.Provider, spec.Content} {
		if _, e = ownedDriveLocal(x); e != nil {
			t.Fatal(e)
		}
	}
	mgmt, _ := url.Parse(spec.Management)
	peer, _ := url.Parse(spec.Provider)
	public, e := os.ReadFile(spec.CA)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		t.Fatal("fixture trust")
	}
	// Refuse all non-loopback dial targets, including on redirects. The
	// Microsoft-named authorization request is rerouted only inside the fixture.
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(a)
		if e != nil || host != "localhost" {
			return nil, fmt.Errorf("fixture dial blocked")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", port))
	}}
	identityTransport := ownedDriveTransport(func(r *http.Request) (*http.Response, error) {
		path, method := r.URL.Path, r.Method
		if r.URL.Scheme != "https" || r.URL.Host != "login.microsoftonline.com" ||
			!(path == "/consumers/oauth2/v2.0/token" && method == "POST" || path == "/consumers/discovery/v2.0/keys" && method == "GET") {
			return nil, fmt.Errorf("unexpected fixture identity request")
		}
		n := r.Clone(r.Context())
		n.URL.Host = peer.Host
		n.Host = peer.Host
		return tr.RoundTrip(n)
	})
	o, e := onedrive.NewPersonalOAuth("fixture-app", "fixture-secret", spec.Management+"/api/onedrive/oauth/callback", identityTransport)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := onedrive.NewConnection(o, onedrive.Config{GraphBase: spec.Provider + "/v1.0", DownloadOrigin: spec.Content, GraphTransport: tr, DownloadTransport: tr, DriveID: "drive", FolderID: "folder"})
	if e != nil {
		t.Fatal(e)
	}
	g, e := core.Open(spec.State)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		t.Fatal(e)
	}
	s, e := server.NewWithOrigin(g, "", spec.Management, assets)
	if e != nil {
		t.Fatal(e)
	}
	if spec.Schedule {
		e = s.ConfigureOneDrive(conn, 3*time.Second)
	} else {
		e = s.ConfigureOneDrive(conn)
	}
	if e != nil {
		t.Fatal(e)
	}
	if spec.Journal != "" {
		w, e := onedrive.NewPersonalUploadWorkflow(conn, "upload-app", "upload-secret", spec.Management+"/api/onedrive/upload/oauth/callback", spec.Content, spec.Journal, onedrive.UploadWorkflowTransports{Identity: identityTransport, Upload: tr})
		if e != nil {
			t.Fatal(e)
		}
		if spec.PairAnchor != "" {
			if e = w.SetPairJournalAnchor(spec.PairAnchor); e != nil {
				t.Fatal(e)
			}
		}
		if e = s.ConfigureOneDriveUpload(w); e != nil {
			t.Fatal(e)
		}
	}

	ln, e := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", mgmt.Port()))
	if e != nil {
		t.Fatal(e)
	}
	h := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second}
	if e = h.ServeTLS(ln, spec.Certificate, spec.PrivateKey); e != nil {
		t.Fatal(e)
	}
}

func ownedDriveBrowserTLS(t *testing.T, dir string) (ca, cert, key string, roots *x509.CertPool) {
	t.Helper()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	a := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Owned Happy browser fixture CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	ad, e := x509.CreateCertificate(rand.Reader, a, a, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	b := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	bd, e := x509.CreateCertificate(rand.Reader, b, a, &leafKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	save := func(name, kind string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca, cert, key = save("ca.pem", "CERTIFICATE", ad), save("cert.pem", "CERTIFICATE", bd), save("key.pem", "PRIVATE KEY", pk)
	roots = x509.NewCertPool()
	c, e := x509.ParseCertificate(ad)
	if e != nil {
		t.Fatal(e)
	}
	roots.AddCert(c)
	return
}

func TestOneDriveActualBrowserDownloadDisconnectRestart(t *testing.T) {
	chrome := os.Getenv("HAPPY_TEST_OWNED_CHROMIUM")
	if chrome == "" {
		t.Skip("set an owned Chromium executable to run browser witness")
	}
	root := t.TempDir()
	stateDir := filepath.Join(root, "local-state")
	if e := os.Mkdir(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	spec := ownedDriveProcess{State: filepath.Join(stateDir, "state.json")}
	pairEnabled := os.Getenv("HAPPY_TEST_OWNED_PAIR_BROWSER") == "1"
	scheduleEnabled := os.Getenv("HAPPY_TEST_OWNED_SCHEDULE_BROWSER") == "1"
	spec.Schedule = scheduleEnabled || pairEnabled
	fillEnabled := os.Getenv("HAPPY_TEST_OWNED_FILL_BROWSER") == "1"
	importEnabled := os.Getenv("HAPPY_TEST_OWNED_IMPORT_BROWSER") == "1"
	uploadEnabled := pairEnabled || fillEnabled || os.Getenv("HAPPY_TEST_OWNED_UPLOAD_BROWSER") == "1"
	if uploadEnabled {
		spec.Journal = filepath.Join(root, "private-journal")
		if e := os.Mkdir(spec.Journal, 0700); e != nil {
			t.Fatal(e)
		}
		if pairEnabled {
			var pin bytes.Buffer
			if e := runOneDrivePairJournal([]string{"--initialize", spec.Journal}, &pin); e != nil {
				t.Fatal(e)
			}
			spec.PairAnchor = strings.TrimSpace(pin.String())
		}
	}

	var roots *x509.CertPool
	spec.CA, spec.Certificate, spec.PrivateKey, roots = ownedDriveBrowserTLS(t, root)
	payload := []byte("大喜 OneDrive 浏览器原始文件\x00\x01\n")
	digest := sha256.Sum256(payload)
	extraPayload := []byte("另一份文件，单独核验 ZIP 内容\x00\n")
	extraDigest := sha256.Sum256(extraPayload)
	const pass = "owned Happy OneDrive browser fixture password"
	p, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned browser fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(spec.State, p)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned OneDrive"}, pass)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	if fillEnabled || importEnabled || spec.Schedule {
		input := filepath.Join(stateDir, "fill-owner-input.json")
		raw, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
		if e := os.WriteFile(input, raw, 0600); e != nil {
			t.Fatal(e)
		}
		l, e := core.OpenLocalIdentity(spec.State, nil)
		if e != nil {
			t.Fatal(e)
		}
		e = l.EnrollOwnedFolders(t.Context(), input, func(core.LocalFolderEnrollmentPlan) bool { return true })
		l.Close()
		if e != nil {
			t.Fatal(e)
		}
		if e = os.Remove(input); e != nil {
			t.Fatal(e)
		}
	}
	reserve := func() (net.Listener, string) {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		_, p, _ := net.SplitHostPort(l.Addr().String())
		return l, "https://localhost:" + p
	}
	ml, mo := reserve()
	ml.Close()
	spec.Management = mo
	var mu sync.Mutex
	calls := struct{ Exchange, Graph, Content, Approvals int }{}
	writerCalls := struct{ Exchange, Approvals, Sessions, Transfers, Readbacks int }{}
	type pairedBrowserIntent struct{ nonce, challenge, scope, app, callback string }
	pendingPairs := map[string]pairedBrowserIntent{}
	codePairs := map[string]pairedBrowserIntent{}
	received := map[string][]byte{}
	uploadNames := map[string]string{"new": "upload-new.txt", "race": "upload-race.txt", "unknown": "upload-unknown.txt"}
	namesake := []byte("已有同名文件不被覆盖")
	fillNewBytes := []byte("fill-new-bytes")
	fillEqualBytes := []byte("same fixture")
	fillClashBytes := []byte("their data")
	if fillEnabled {
		uploadNames["fillnew"] = "fill-new.txt"
		uploadNames["fillequal"] = "fill-equal.txt"
		uploadNames["fillclash"] = "fill-clash.txt"
		received["fillequal"] = fillEqualBytes
		received["fillclash"] = fillClashBytes
	}

	pairMode := ""
	pairScans := 0
	pairInbound := []byte("owned Graph later inbound bytes")
	pairPending := []byte("owned Graph pending inbound bytes")
	pairMine := []byte("owned local outbound bytes")
	if pairEnabled {
		uploadNames["pairclash"] = "pair-clash.txt"
		uploadNames["pairfirst"] = "pair-first.txt"
		uploadNames["pairsecond"] = "pair-second.txt"
		uploadNames["pairin"] = "pair-inbound.txt"
		uploadNames["pairpartial"] = "pair-partial.txt"
		uploadNames["pairpending"] = "pair-pending.txt"
		uploadNames["pairunknown"] = "pair-unknown.txt"
		received["pairclash"] = []byte("remote namesake original")
	}

	writerBytes := []byte("浏览器上传，用于读回验证\x00\n")
	signer, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	const consumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	const consumerIssuer = "https://login.microsoftonline.com/" + consumerTenant + "/v2.0"
	const accountObject = "31b6d406-caf5-4e19-aa17-d881803807aa"

	var challenge string
	approved, moved, exportFault := false, false, false
	scheduleMode, folderTag := "", 0
	startTLS := func(l net.Listener, h http.Handler) {
		s := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second}
		done := make(chan error, 1)
		go func() { done <- s.ServeTLS(l, spec.Certificate, spec.PrivateKey) }()
		t.Cleanup(func() {
			s.Close()
			if e := <-done; e != nil && e != http.ErrServerClosed {
				t.Error(e)
			}
		})
	}
	cl, co := reserve()
	spec.Content = co
	startTLS(cl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if id, ok := strings.CutPrefix(r.URL.Path, "/signed-upload/"); ok {
			writerCalls.Transfers++
			raw, e := io.ReadAll(r.Body)
			expected := writerBytes
			if fillEnabled && id == "fillnew" {
				expected = fillNewBytes
			}
			if pairEnabled && (id == "pairfirst" || id == "pairsecond" || id == "pairpartial" || id == "pairunknown") {
				expected = pairMine
			}
			if e != nil || r.Method != "PUT" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" || uploadNames[id] == "" || !bytes.Equal(raw, expected) || r.Header.Get("Content-Range") != fmt.Sprintf("bytes 0-%d/%d", len(raw)-1, len(raw)) {
				t.Error("unexpected signed upload")
				http.Error(w, "deny", 403)
				return
			}
			if _, exists := received[id]; exists {
				t.Error("signed content retransmission")
				http.Error(w, "deny", 409)
				return
			}
			if id == "race" {
				received[id] = bytes.Clone(namesake)
				w.WriteHeader(409)
				fmt.Fprint(w, `{"error":{"code":"nameAlreadyExists"}}`)
				return
			}
			received[id] = bytes.Clone(raw)
			if id == "unknown" || id == "pairunknown" {
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
				return
			}
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"id":%q,"name":%q,"eTag":"created","file":{},"size":%d,"parentReference":{"driveId":"drive","id":"sub"}}`, id, uploadNames[id], len(raw))
			return
		}
		if id, ok := strings.CutPrefix(r.URL.Path, "/signed-readback/"); ok {
			if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" || received[id] == nil {
				t.Error("invalid signed readback")
				http.Error(w, "deny", 403)
				return
			}
			writerCalls.Readbacks++
			if id == "pairpending" && pairMode == "import-failure" {
				w.WriteHeader(503)
				return
			}
			_, _ = w.Write(received[id])
			return
		}
		if r.Method != "GET" || (r.URL.Path != "/content" && r.URL.Path != "/extra") || r.URL.Query().Get("fixture") != "proof" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" {
			t.Error("invalid independent content request")
			http.Error(w, "deny", 403)
			return
		}
		calls.Content++
		if r.URL.Path == "/extra" {
			if exportFault {
				w.WriteHeader(503)
				return
			}
			_, _ = w.Write(extraPayload)
			return
		}
		_, _ = w.Write(payload)
	}))
	pl, po := reserve()
	spec.Provider = po
	const token = "owned-fixture-read-token"
	startTLS(pl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		callback := spec.Management + "/api/onedrive/oauth/callback"
		switch r.URL.Path {
		case "/fixture/export-fault":
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			exportFault = true
			w.WriteHeader(204)
			return
		case "/fixture/write-counts":
			_ = json.NewEncoder(w).Encode(writerCalls)
			return
		case "/fixture/write-bytes":
			id := r.URL.Query().Get("item")
			if received[id] == nil {
				http.Error(w, "missing", 404)
				return
			}
			_, _ = w.Write(received[id])
			return
		case "/consumers/discovery/v2.0/keys":
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("JWKS received secret")
				http.Error(w, "deny", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kid": "owned-write-key", "n": base64.RawURLEncoding.EncodeToString(signer.N.Bytes()), "e": "AQAB", "use": "sig", "alg": "RS256", "kty": "RSA", "issuer": consumerIssuer}}})
			return
		case "/fixture/pair-mode":
			mode := r.URL.Query().Get("stage")
			if !pairEnabled || r.Method != "POST" || (mode != "drift" && mode != "stable" && mode != "later" && mode != "omit-prior" && mode != "import-failure") {
				http.Error(w, "deny", 403)
				return
			}
			pairMode, pairScans = mode, 0
			if mode == "later" {
				received["pairin"] = bytes.Clone(pairInbound)
			}
			if mode == "import-failure" {
				received["pairpending"] = bytes.Clone(pairPending)
			}
			w.WriteHeader(204)
			return
		case "/fixture/schedule-mode":
			mode := r.URL.Query().Get("stage")
			if !spec.Schedule || r.Method != "POST" || !(mode == "broken" || mode == "changed" || mode == "stable" || mode == "throttled") {
				http.Error(w, "deny", 403)
				return
			}
			scheduleMode, exportFault = mode, false
			w.WriteHeader(204)
			return
		case "/fixture/counts":
			_ = json.NewEncoder(w).Encode(calls)
			return
		case "/fixture/move":
			if r.Method != "POST" {
				http.Error(w, "deny", 405)
				return
			}
			moved = true
			w.WriteHeader(204)
			return
		case "/consumers/oauth2/v2.0/authorize":
			q := r.URL.Query()
			if uploadEnabled && q.Get("nonce") != "" {
				app, scope := q.Get("client_id"), q.Get("scope")
				uploadCallback := spec.Management + "/api/onedrive/upload/oauth/callback"
				if len(q.Get("nonce")) != 43 || len(q.Get("state")) != 43 || len(q.Get("code_challenge")) != 43 || q.Get("code_challenge_method") != "S256" ||
					!(app == "fixture-app" && scope == "openid profile Files.Read" || app == "upload-app" && scope == "openid profile Files.ReadWrite") || q.Get("redirect_uri") != uploadCallback {
					t.Error("invalid paired browser authorization")
					http.Error(w, "deny", 403)
					return
				}
				pendingPairs[q.Get("state")] = pairedBrowserIntent{q.Get("nonce"), q.Get("code_challenge"), scope, app, uploadCallback}
				form := template.Must(template.New("write").Parse(`<!doctype html><title>Owned upload extension approval</title><form action="/fixture/allow" method="post"><input type="hidden" name="state" value="{{.}}"><button id="allow">Allow this access</button></form>`))
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' "+spec.Management)
				_ = form.Execute(w, q.Get("state"))
				return
			}
			if r.Method != "GET" || q.Get("scope") != "Files.Read" || q.Get("redirect_uri") != callback || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 43 || len(q.Get("code_challenge")) != 43 {
				t.Error("incorrect provider consent")
				http.Error(w, "deny", 403)
				return
			}
			challenge = q.Get("code_challenge")
			form := template.Must(template.New("owned").Parse(`<!doctype html><title>Owned OneDrive consent fixture</title><form action="/fixture/allow" method="post"><input type="hidden" name="state" value="{{.}}"><button id="allow">Allow read-only</button></form>`))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' "+spec.Management)
			_ = form.Execute(w, q.Get("state"))
			return
		case "/fixture/allow":
			if r.Method == "POST" && r.ParseForm() == nil {
				state := r.Form.Get("state")
				if proof, ok := pendingPairs[state]; ok {
					delete(pendingPairs, state)
					code := "pair-" + state
					codePairs[code] = proof
					writerCalls.Approvals++
					http.Redirect(w, r, proof.callback+"?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), 303)
					return
				}
			}
			if r.Method != "POST" || r.ParseForm() != nil || len(r.Form.Get("state")) != 43 || challenge == "" || approved {
				http.Error(w, "deny", 403)
				return
			}
			approved = true
			calls.Approvals++
			http.Redirect(w, r, callback+"?code=owned-test-code&state="+url.QueryEscape(r.Form.Get("state")), 303)
			return
		case "/consumers/oauth2/v2.0/token":
			if r.Method == "POST" && r.ParseForm() == nil {
				code := r.Form.Get("code")
				if proof, ok := codePairs[code]; ok {
					delete(codePairs, code)
					writerCalls.Exchange++
					digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
					expectedSecret := "fixture-secret"
					if proof.app == "upload-app" {
						expectedSecret = "upload-secret"
					}
					if r.Form.Get("scope") != proof.scope || r.Form.Get("client_id") != proof.app || r.Form.Get("client_secret") != expectedSecret || r.Form.Get("redirect_uri") != proof.callback || base64.RawURLEncoding.EncodeToString(digest[:]) != proof.challenge {
						t.Error("wrong paired write token contract")
						http.Error(w, "deny", 403)
						return
					}
					access := proof.app + "-new-paired-token"
					at := sha256.Sum256([]byte(access))
					t0 := time.Now().Unix()
					body, _ := json.Marshal(map[string]any{"iss": consumerIssuer, "aud": proof.app, "tid": consumerTenant, "oid": accountObject, "sub": proof.app + "-subject", "iat": t0, "exp": t0 + 600, "nonce": proof.nonce, "ver": "2.0", "at_hash": base64.RawURLEncoding.EncodeToString(at[:16])})
					input := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256","kid":"owned-write-key"}`)) + "." + base64.RawURLEncoding.EncodeToString(body)
					sha := sha256.Sum256([]byte(input))
					signature, e := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sha[:])
					if e != nil {
						t.Error(e)
						http.Error(w, "deny", 500)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "expires_in": 600, "scope": proof.scope, "token_type": "Bearer", "id_token": input + "." + base64.RawURLEncoding.EncodeToString(signature)})
					return
				}
			}
			calls.Exchange++
			if r.Method != "POST" || r.ParseForm() != nil {
				http.Error(w, "deny", 403)
				return
			}
			v := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !approved || calls.Exchange != 1 || r.Form.Get("scope") != "Files.Read" || r.Form.Get("code") != "owned-test-code" || r.Form.Get("client_id") != "fixture-app" || r.Form.Get("client_secret") != "fixture-secret" || r.Form.Get("redirect_uri") != callback || base64.RawURLEncoding.EncodeToString(v[:]) != challenge {
				t.Error("invalid exact PKCE exchange")
				http.Error(w, "deny", 403)
				return
			}
			fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","scope":"Files.Read","expires_in":3600}`, token)
			return
		}
		if strings.HasSuffix(r.URL.Path, ":/createUploadSession") {
			writerCalls.Sessions++
			if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer upload-app-new-paired-token" {
				t.Error("unauthorized Graph writer")
				http.Error(w, "deny", 403)
				return
			}
			var body struct{ Item map[string]string }
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil || body.Item["@microsoft.graph.conflictBehavior"] != "fail" {
				t.Error("write session was not create-only")
				http.Error(w, "deny", 403)
				return
			}
			found := ""
			for i, n := range uploadNames {
				if n == body.Item["name"] {
					found = i
				}
			}
			if found == "" || r.URL.Path != "/v1.0/drives/drive/items/sub:/"+uploadNames[found]+":/createUploadSession" {
				t.Error("unapproved write destination")
				http.Error(w, "deny", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"uploadUrl": spec.Content + "/signed-upload/" + found, "expirationDateTime": time.Now().Add(time.Minute).Format(time.RFC3339)})
			return
		}
		calls.Graph++
		if r.Method != "GET" || (r.Header.Get("Authorization") != "Bearer "+token && r.Header.Get("Authorization") != "Bearer fixture-app-new-paired-token") {
			t.Error("invalid Graph read")
			http.Error(w, "deny", 403)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
		case "folder":
			fmt.Fprint(w, `{"id":"folder","name":"已批目录","folder":{},"parentReference":{"driveId":"drive","id":"root"}}`)
		case "folder/children":
			if r.URL.Query().Get("$skiptoken") == "fixture-page-two" {
				fmt.Fprint(w, `{"value":[{"id":"sibling","name":"上级旁支.txt","file":{},"eTag":"sibling-rev","size":7,"parentReference":{"driveId":"drive","id":"folder"}}]}`)
			} else {
				fmt.Fprintf(w, `{"value":[{"id":"sub","name":"工作子目录","folder":{},"parentReference":{"driveId":"drive","id":"folder"}},{"id":"remote","name":"跨盘快捷方式","file":{},"remoteItem":{"id":"elsewhere"},"parentReference":{"driveId":"drive","id":"folder"}}],"@odata.nextLink":%q}`, spec.Provider+"/v1.0/drives/drive/items/folder/children?%24skiptoken=fixture-page-two")
			}
		case "sub":
			fmt.Fprintf(w, `{"id":"sub","name":"工作子目录","folder":{},"cTag":"folder-%d","parentReference":{"driveId":"drive","id":"folder"}}`, folderTag)
		case "sub/children":
			item := func(id, n, rev string, size int) map[string]any {
				return map[string]any{"id": id, "name": n, "eTag": rev, "size": size, "file": map[string]any{}, "parentReference": map[string]string{"driveId": "drive", "id": "sub"}}
			}
			rows := []map[string]any{item("file", "试用 文件.txt", "rev1", len(payload)), item("extra", "第二文件.txt", "rev2", len(extraPayload))}
			if pairEnabled && pairMode != "" {
				if r.URL.Query().Get("$skiptoken") == "pair-next" {
					page := []map[string]any{}
					for _, id := range []string{"pairclash", "pairfirst", "pairsecond", "pairin", "pairpartial", "pairpending", "pairunknown"} {
						if received[id] == nil || (id == "pairclash" && pairMode == "drift" && pairScans%2 == 1) || (id == "pairfirst" && pairMode == "omit-prior") {
							continue
						}
						page = append(page, item(id, uploadNames[id], "created", len(received[id])))
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"value": page})
					return
				}
				pairScans++
				_ = json.NewEncoder(w).Encode(map[string]any{"value": rows, "@odata.nextLink": spec.Provider + "/v1.0/drives/drive/items/sub/children?%24skiptoken=pair-next"})
				return
			}
			if scheduleMode != "" {
				if scheduleMode == "throttled" {
					w.Header().Set("Retry-After", "9")
					w.WriteHeader(429)
					return
				}
				if r.URL.Query().Get("$skiptoken") == "scheduled-next" {
					if scheduleMode == "broken" {
						w.WriteHeader(503)
						return
					}
					if scheduleMode == "changed" {
						folderTag++
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"value": rows[:1]})
					return
				}
				// The proposed new file is on page one: a failed later
				// continuation cannot be treated as a successful partial scan.
				_ = json.NewEncoder(w).Encode(map[string]any{"value": rows[1:], "@odata.nextLink": spec.Provider + "/v1.0/drives/drive/items/sub/children?%24skiptoken=scheduled-next"})
				return
			}
			if fillEnabled {
				for _, id := range []string{"fillequal", "fillclash", "fillnew"} {
					if received[id] != nil {
						rows = append(rows, item(id, uploadNames[id], "created", len(received[id])))
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": rows})

		case "sibling":
			fmt.Fprint(w, `{"id":"sibling","name":"上级旁支.txt","file":{},"eTag":"sibling-rev","size":7,"parentReference":{"driveId":"drive","id":"folder"}}`)
		case "file":
			parent := "sub"
			if moved {
				parent = "outside"
			}
			fmt.Fprintf(w, `{"id":"file","name":"试用 文件.txt","file":{},"eTag":"rev1","size":%d,"parentReference":{"driveId":"drive","id":%q}}`, len(payload), parent)
		case "outside":
			fmt.Fprint(w, `{"id":"outside","name":"授权外","folder":{},"parentReference":{"driveId":"drive","id":"root"}}`)
		case "root":
			fmt.Fprint(w, `{"id":"root","name":"root","folder":{},"parentReference":{"driveId":"drive"}}`)
		case "extra":
			fmt.Fprintf(w, `{"id":"extra","name":"第二文件.txt","file":{},"eTag":"rev2","size":%d,"parentReference":{"driveId":"drive","id":"sub"}}`, len(extraPayload))
		case "extra/content":
			http.Redirect(w, r, spec.Content+"/extra?fixture=proof", 302)
		case "file/content":
			if moved {
				t.Error("moved file reached content route")
				http.Error(w, "deny", 403)
				return
			}
			http.Redirect(w, r, spec.Content+"/content?fixture=proof", 302)
		default:
			p := strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/")
			id := strings.TrimSuffix(p, "/content")
			if uploadNames[id] != "" && received[id] != nil {
				if strings.HasSuffix(p, "/content") {
					http.Redirect(w, r, spec.Content+"/signed-readback/"+id, 302)
					return
				}
				fmt.Fprintf(w, `{"id":%q,"name":%q,"eTag":"created","file":{},"size":%d,"parentReference":{"driveId":"drive","id":"sub"}}`, id, uploadNames[id], len(received[id]))
				return
			}
			t.Errorf("unexpected Graph path %s", r.URL.Path)
			http.Error(w, "deny", 404)
		}
	}))
	specFile := filepath.Join(root, "process.json")
	raw, _ := json.Marshal(spec)
	if e = os.WriteFile(specFile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	start := func() func() {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnedOneDriveBrowserServerProcess$")
		cmd.Env = append(os.Environ(), "HAPPY_TEST_OWNED_ONEDRIVE_PROCESS="+specFile)
		var log bytes.Buffer
		cmd.Stdout = &log
		cmd.Stderr = &log
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		stopped := false
		stop := func() {
			if !stopped {
				stopped = true
				_ = cmd.Process.Kill()
				<-done
			}
		}
		t.Cleanup(stop)
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		client := &http.Client{Transport: tr, Timeout: time.Second}
		defer tr.CloseIdleConnections()
		for deadline := time.Now().Add(9 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
			r, e := client.Get(spec.Management + "/api/auth/mode")
			if e == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode == 200 {
					return stop
				}
			}
		}
		stop()
		t.Fatalf("browser process did not start: %s", log.String())
		return nil
	}
	script, e := filepath.Abs("../../scripts/interop/onedrive/browser-witness.mjs")
	if e != nil {
		t.Fatal(e)
	}
	browser := func(stage string) {
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "node", script, spec.Management, spec.Provider, stage, filepath.Join(root, stage), chrome, "/usr/bin/certutil", spec.CA, hex.EncodeToString(digest[:]), fmt.Sprint(uploadEnabled), fmt.Sprint(fillEnabled), hex.EncodeToString(extraDigest[:]))
		cmd.Env = append(os.Environ(), "HAPPY_OWNED_BROWSER_PASSWORD="+pass, "NODE_EXTRA_CA_CERTS="+spec.CA)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("browser %s: %v\n%s", stage, e, out)
		}
		t.Logf("%s", out)
	}
	stop := start()
	browser("initial")
	stop()
	mu.Lock()
	before := calls
	writeBefore := writerCalls
	if fillEnabled && (!bytes.Equal(received["fillnew"], fillNewBytes) || !bytes.Equal(received["fillequal"], fillEqualBytes) || !bytes.Equal(received["fillclash"], fillClashBytes)) {
		t.Error("fill bytes or preserved namesake differ")
	}

	if pairEnabled {
		for _, id := range []string{"pairfirst", "pairsecond", "pairpartial", "pairunknown"} {
			if !bytes.Equal(received[id], pairMine) {
				t.Error("paired upload bytes differ", id)
			}
		}
	}
	if uploadEnabled && !pairEnabled && (!bytes.Equal(received["new"], writerBytes) || !bytes.Equal(received["race"], namesake) || !bytes.Equal(received["unknown"], writerBytes)) {
		t.Error("write fixture final bytes mismatch")
	}
	mu.Unlock()
	contentExpected := 5
	if importEnabled {
		contentExpected++
	}
	if scheduleEnabled {
		contentExpected++
	}
	if before.Exchange != 1 || before.Content != contentExpected || before.Approvals != 1 || before.Graph < 1 {
		t.Fatal("unexpected initial counts", before)
	}
	count := 3
	if fillEnabled {
		count = 4
	}
	if pairEnabled && (writeBefore.Exchange != 2 || writeBefore.Sessions != 4 || writeBefore.Transfers != 4 || writeBefore.Readbacks != 6) {
		t.Fatal("wrong paired fixture counts", writeBefore)
	}
	if uploadEnabled && !pairEnabled && (writeBefore.Exchange != 2 || writeBefore.Transfers != count || writeBefore.Sessions != count || (!fillEnabled && writeBefore.Readbacks != 1) || (fillEnabled && writeBefore.Readbacks < 2)) {
		t.Fatal("write fixture counts differ", writeBefore)
	}
	stop = start()
	browser("restart")
	stop()
	mu.Lock()
	after := calls
	writeAfter := writerCalls
	mu.Unlock()
	if writeAfter != writeBefore {
		t.Fatal("write provider contacted after restart", writeBefore, writeAfter)
	}
	if before != after {
		t.Fatalf("provider contacted after restart: %v -> %v", before, after)
	}
	if pairEnabled {
		spec.State = stageOwnedNativeColdState(t, spec.State)
		old := spec.Journal
		spec.Journal = filepath.Join(root, "copied-journal")
		if raw, e := exec.Command("cp", "-a", "--", old, spec.Journal).CombinedOutput(); e != nil {
			t.Fatalf("copy synthetic journal: %v %s", e, raw)
		}
		raw, e := json.Marshal(spec)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(specFile, raw, 0600); e != nil {
			t.Fatal(e)
		}
		stop = start()
		browser("cold")
		stop()
		mu.Lock()
		stillRead, stillWrite := calls, writerCalls
		mu.Unlock()
		if stillRead != after || stillWrite != writeAfter {
			t.Fatal("independent cold archive contacted Graph without approval", stillRead, stillWrite)
		}
	}

}

func stageOwnedNativeColdState(t *testing.T, source string) string {
	t.Helper()
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(base, "owned-native-volume.tgz")
	if p, e := exec.Command("tar", "--format=gnu", "-czf", archive, "-C", filepath.Dir(source), ".").CombinedOutput(); e != nil {
		t.Fatalf("archive owned stopped process: %v %s", e, p)
	}
	if e := os.Chmod(archive, 0600); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	p, e := exec.Command("python3", "../../docker/stage-cold-restore.py", archive, "--sha256", fmt.Sprintf("%x", sha256.Sum256(raw)), "--private-parent", base).CombinedOutput()
	const prefix = "restore_stage_ready "
	line := strings.TrimSpace(string(p))
	if e != nil || !strings.HasPrefix(line, prefix) {
		t.Fatalf("stage own independent archive %v %s", e, p)
	}
	inside := strings.TrimPrefix(line, prefix)
	if filepath.Dir(inside) != base || inside == filepath.Dir(source) {
		t.Fatal("native cold copy not independent")
	}
	return filepath.Join(inside, "state.json")
}
