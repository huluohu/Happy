package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/webdavservice"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type webdavHTTPFixture struct {
	*fileServerFixture
	owner     string
	directory string
}

func webdavManagementServer(t *testing.T) *webdavHTTPFixture {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "state.json")
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture", Role: "owner"}, verifier)
	if e != nil {
		t.Fatal(e)
	}
	rawIdentity, e := book.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(map[string]any{"schema": 3, "version": 0, "appliedVersion": 0, "writeBlocked": false, "services": []any{}, "snapshots": []any{}, "jobs": []any{}, "audit": []any{}, "runtime": map[string]string{}, "idempotencyKeys": map[string]string{}, "identity": json.RawMessage(rawIdentity)})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e := core.OpenWithOptions(path, core.OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	ts := httptest.NewUnstartedServer(nil)
	s := New(g, "unused-bootstrap", ts.Listener.Addr().String(), nil)
	ts.Config.Handler = s
	ts.Start()
	t.Cleanup(ts.Close)
	f := &webdavHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}, directory: dir}
	f.login(t, "fixture-owner")
	response := f.call(t, "GET", "/api/state", nil, "")
	var state struct {
		Owner string `json:"ownerStamp"`
	}
	if json.Unmarshal(response.body, &state) != nil || state.Owner == "" {
		t.Fatal(string(response.body))
	}
	f.owner = state.Owner
	return f
}
func (f *webdavHTTPFixture) command(t *testing.T, path string, body any) fileHTTPReply {
	t.Helper()
	raw, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	r, _ := http.NewRequest("POST", f.ts.URL+path, bytes.NewReader(raw))
	r.Header.Set("Origin", f.ts.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Happy-Session", f.stamp)
	r.Header.Set("X-Happy-Owner", f.owner)
	r.AddCookie(f.cookie)
	return f.send(t, r)
}
func TestWebDAVHTTPRealInitializationApprovalReceiptAndInventory(t *testing.T) {
	f := webdavManagementServer(t)
	preview := f.command(t, "/api/webdav/initialize/preview", map[string]any{"version": 0, "service": "private-dav", "users": []string{"alice", "bob"}})
	var plan core.WebDAVInitPlan
	if preview.status != 200 || json.Unmarshal(preview.body, &plan) != nil || plan.ResourceID == "" || len(plan.Subjects) != 2 {
		t.Fatal("preview", preview.status, string(preview.body))
	}
	entries, _ := os.ReadDir(f.directory)
	for _, e := range entries {
		if strings.Contains(e.Name(), plan.ResourceID) {
			t.Fatal("preview created resource")
		}
	}
	command := map[string]any{"planId": plan.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": false}
	if r := f.command(t, "/api/webdav/initialize/execute", command); r.status != 400 {
		t.Fatal("missing confirmation", r.status, string(r.body))
	}
	command["confirm"] = true
	execute := f.command(t, "/api/webdav/initialize/execute", command)
	var job core.Job
	if execute.status != 200 || json.Unmarshal(execute.body, &job) != nil || job.Status != "succeeded" || job.Operation != "webdav.initialize" || job.Digest != plan.Digest {
		t.Fatal("execute", execute.status, string(execute.body))
	}
	receipt := f.command(t, "/api/webdav/initialize/receipt", map[string]string{"planId": plan.ID})
	if receipt.status != 200 || !bytes.Equal(receipt.body, execute.body) {
		t.Fatal("receipt", receipt.status, string(receipt.body))
	}
	duplicate := f.command(t, "/api/webdav/initialize/execute", command)
	if duplicate.status != 200 || !bytes.Equal(duplicate.body, execute.body) {
		t.Fatal("duplicate", duplicate.status, string(duplicate.body))
	}
	inventory := f.command(t, "/api/webdav/resources", map[string]any{})
	var resources []core.WebDAVResourceSummary
	if inventory.status != 200 || json.Unmarshal(inventory.body, &resources) != nil || len(resources) != 1 || resources[0].Blocked || resources[0].ResourceID != plan.ResourceID || resources[0].Status != "succeeded" {
		t.Fatal("inventory", inventory.status, string(inventory.body))
	}
	for _, reply := range []fileHTTPReply{preview, execute, receipt, inventory} {
		if strings.Contains(string(reply.body), f.directory) || strings.Contains(string(reply.body), "synthetic enrolled") || reply.header.Get("Cache-Control") != "no-store" {
			t.Fatal("unsafe projection")
		}
	}
	cancelPlan := f.command(t, "/api/webdav/initialize/preview", map[string]any{"version": 0, "service": "cancelled-dav", "users": []string{"alice"}})
	json.Unmarshal(cancelPlan.body, &plan)
	cancel := f.command(t, "/api/webdav/initialize/cancel", map[string]string{"planId": plan.ID})
	if cancel.status != 200 || !strings.Contains(string(cancel.body), `"cancelled":true`) {
		t.Fatal("cancel", cancel.status, string(cancel.body))
	}
	command["planId"] = plan.ID
	command["key"] = "k-" + strings.Repeat("b", 32)
	if r := f.command(t, "/api/webdav/initialize/execute", command); r.status != 409 {
		t.Fatal("cancelled applied", r.status, string(r.body))
	}
}
func TestWebDAVHTTPClosedTransportAndExactJSON(t *testing.T) {
	f := webdavManagementServer(t)
	for _, tc := range []struct {
		name, path, body string
		status           int
	}{
		{"case", "/api/webdav/initialize/preview", `{"Version":0,"service":"dav","users":["alice"]}`, 400},
		{"duplicate", "/api/webdav/initialize/preview", `{"version":0,"version":0,"service":"dav","users":["alice"]}`, 400},
		{"missing", "/api/webdav/initialize/preview", `{"service":"dav","users":["alice"]}`, 400},
		{"trailing", "/api/webdav/initialize/preview", `{"version":0,"service":"dav","users":["alice"]}{}`, 400},
		{"null", "/api/webdav/initialize/preview", `{"version":null,"service":"dav","users":["alice"]}`, 400},
		{"unsafe", "/api/webdav/initialize/preview", `{"version":9007199254740992,"service":"dav","users":["alice"]}`, 400},
		{"query", "/api/webdav/initialize/preview?x=1", `{}`, 400},
		{"escaped", "/api/webdav/initialize/%70review", `{}`, 400},
		{"unknown", "/api/webdav/initialize/nope", `{}`, 404},
		{"size", "/api/webdav/initialize/preview", strings.Repeat(" ", 4097), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("POST", f.ts.URL+tc.path, strings.NewReader(tc.body))
			r.Header.Set("Origin", f.ts.URL)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Happy-Session", f.stamp)
			r.Header.Set("X-Happy-Owner", f.owner)
			r.AddCookie(f.cookie)
			got := f.send(t, r)
			if got.status != tc.status {
				t.Fatal(got.status, string(got.body))
			}
		})
	}
	for _, name := range []string{"owner", "session", "cookie", "origin", "duplicate-origin", "host", "encoding", "range", "fetch"} {
		t.Run(name, func(t *testing.T) {
			r, _ := http.NewRequest("POST", f.ts.URL+"/api/webdav/resources", strings.NewReader(`{}`))
			r.Header.Set("Origin", f.ts.URL)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Happy-Session", f.stamp)
			r.Header.Set("X-Happy-Owner", f.owner)
			r.AddCookie(f.cookie)
			want := 403
			switch name {
			case "owner":
				r.Header.Del("X-Happy-Owner")
				want = 401
			case "session":
				r.Header.Del("X-Happy-Session")
				want = 401
			case "cookie":
				r.Header.Del("Cookie")
				want = 401
			case "origin":
				r.Header.Set("Origin", "http://else.invalid")
			case "duplicate-origin":
				r.Header.Add("Origin", f.ts.URL)
			case "host":
				r.Host = "else.invalid"
			case "encoding":
				r.Header.Set("Content-Encoding", "gzip")
				want = 415
			case "range":
				r.Header.Set("Range", "bytes=0-1")
				want = 416
			case "fetch":
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			}
			got := f.send(t, r)
			if got.status != want {
				t.Fatal(got.status, string(got.body))
			}
		})
	}
}

// Every management step is a real authenticated loopback HTTP request, and the
// DAV client connects to the Gateway's shared TLS listener, not a test handler.
func TestWebDAVHTTPManagementToActualSharedTLS(t *testing.T) {
	f := webdavManagementServer(t)
	const readerPassword = "synthetic webdav read-only password"
	const alicePassword = "synthetic independent dav password"
	const bobPassword = "synthetic other independent dav password"
	const secondReaderPassword = "synthetic second reviewer password"
	for _, invalid := range []any{
		[]map[string]string{{"username": "reader", "owner": "missing"}},
		[]map[string]string{{"username": "alice", "owner": "bob"}},
		[]map[string]string{{"username": "reader", "owner": "alice"}, {"username": "reader", "owner": "bob"}},
	} {
		bad := f.command(t, "/api/webdav/initialize/preview", map[string]any{"version": 0, "service": "private-dav", "users": []string{"alice", "bob"}, "readOnly": invalid})
		if bad.status != 400 {
			t.Fatal("unsafe share binding", bad.status, string(bad.body))
		}
	}
	preview := f.command(t, "/api/webdav/initialize/preview", map[string]any{"version": 0, "service": "private-dav", "users": []string{"alice", "bob"}, "readOnly": []map[string]string{{"username": "reader", "owner": "alice"}, {"username": "second-reader", "owner": "alice"}}})
	var resource core.WebDAVInitPlan
	if preview.status != 200 || json.Unmarshal(preview.body, &resource) != nil || len(resource.Subjects) != 4 || !strings.Contains(string(preview.body), `"readOnlyFor":"alice"`) {
		t.Fatal(preview.status, string(preview.body))
	}
	if r := f.command(t, "/api/webdav/initialize/execute", map[string]any{"planId": resource.ID, "key": "k-" + strings.Repeat("c", 32), "confirm": true}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(97), Subject: pkix.Name{CommonName: "dav.test"}, DNSNames: []string{"dav.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(private)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(privatePEM)
	ordinary := func(path string, body any) fileHTTPReply {
		r := f.json(t, path, body)
		if r.status != 200 {
			t.Fatalf("%s: %d %s", path, r.status, r.body)
		}
		return r
	}
	commit := func(raw fileHTTPReply) core.Plan {
		var p core.Plan
		if e := json.Unmarshal(raw.body, &p); e != nil {
			t.Fatal(e)
		}
		ordinary("/api/execute", map[string]any{"planId": p.ID, "key": core.NewID(), "confirm": true})
		return p
	}
	commit(ordinary("/api/certificates/preview", map[string]any{"name": "dav-cert", "pem": string(cert), "enabled": true}))
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	spec := core.Spec{Kind: "webdav", Name: "private-dav", Listen: address, HTTPHost: net.JoinHostPort("dav.test", port), HTTPPathPrefix: "/dav", FrontendProtocol: "https", HTTPAuth: &core.BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}, WebDAV: &core.WebDAVPolicy{Version: "private-dav-v1", ResourceID: resource.ResourceID, MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 10}}
	stageRaw := ordinary("/api/http/auth/stage", map[string]any{"service": spec.Name, "users": []map[string]string{{"username": "alice", "password": "synthetic independent dav password"}, {"username": "bob", "password": bobPassword}, {"username": "reader", "password": readerPassword}, {"username": "second-reader", "password": secondReaderPassword}}})
	var stage struct {
		ID string `json:"id"`
	}
	json.Unmarshal(stageRaw.body, &stage)
	commit(ordinary("/api/http/auth/preview", map[string]any{"spec": spec, "stageId": stage.ID}))
	stateRaw := f.call(t, "GET", "/api/state", nil, "")
	var state struct {
		Version uint64 `json:"version"`
	}
	json.Unmarshal(stateRaw.body, &state)
	materialRaw := ordinary("/api/http/tls/material", map[string]any{"certificate": "dav-cert", "version": state.Version, "keyPEM": string(privatePEM)})
	var material struct {
		ID string `json:"id"`
	}
	json.Unmarshal(materialRaw.body, &material)
	tlsRaw := ordinary("/api/http/tls/preview", map[string]any{"listen": address, "certificate": "dav-cert", "materialId": material.ID, "enabled": true, "version": state.Version})
	var tlsPlan struct {
		ID string `json:"id"`
	}
	json.Unmarshal(tlsRaw.body, &tlsPlan)
	ordinary("/api/http/tls/execute", map[string]any{"planId": tlsPlan.ID, "key": core.NewID(), "confirm": true})
	spec.Enabled = true
	reused := ordinary("/api/http/auth/stage", map[string]any{"service": spec.Name, "users": []map[string]string{
		{"username": "alice", "password": "synthetic caf\u00e9 fixture password"},
		{"username": "reader", "password": "synthetic cafe\u0301 fixture password"},
	}})
	var badStage struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(reused.body, &badStage) != nil || badStage.ID == "" {
		t.Fatal("could not stage duplicate-secrets fixture")
	}
	if p := f.json(t, "/api/http/auth/preview", map[string]any{"spec": spec, "stageId": badStage.ID}); p.status == 200 {
		t.Fatal("equivalent reader and writer passwords could be activated")
	}
	stageRaw = ordinary("/api/http/auth/stage", map[string]any{"service": spec.Name, "users": []map[string]string{{"username": "alice", "password": "synthetic independent dav password"}, {"username": "bob", "password": bobPassword}, {"username": "reader", "password": readerPassword}, {"username": "second-reader", "password": secondReaderPassword}}})
	json.Unmarshal(stageRaw.body, &stage)
	commit(ordinary("/api/http/auth/preview", map[string]any{"spec": spec, "stageId": stage.ID}))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("synthetic root")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "dav.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	call := func(t *testing.T, user, password, method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, "https://"+spec.HTTPHost+path, strings.NewReader(body))
		if user != "" {
			r.SetBasicAuth(user, password)
		}
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		raw, e := io.ReadAll(response.Body)
		if e != nil {
			t.Fatal(e)
		}
		return response.StatusCode, string(raw)
	}
	if code, body := call(t, "alice", "synthetic independent dav password", "PUT", "/dav/actual", "private synthetic DAV payload"); code != 201 {
		t.Fatal(code, body)
	}
	if code, body := call(t, "alice", "synthetic independent dav password", "GET", "/dav/actual", ""); code != 200 || body != "private synthetic DAV payload" {
		t.Fatal(code, body)
	}
	if code, body := call(t, "bob", "synthetic other independent dav password", "GET", "/dav/actual", ""); code != 404 {
		t.Fatal("subject isolation", code, body)
	}
	if code, body := call(t, "reader", readerPassword, "GET", "/dav/actual", ""); code != 200 || body != "private synthetic DAV payload" {
		t.Fatal("approved reader cannot read writer's data", code, body)
	}
	ownerListingStatus, ownerListing := call(t, "alice", alicePassword, "PROPFIND", "/dav/", "")
	expectedTag := fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte("private synthetic DAV payload")))
	if code, body := call(t, "reader", readerPassword, "PROPFIND", "/dav/", ""); code != 207 || ownerListingStatus != 207 ||
		!strings.Contains(body, "/dav/actual") || !strings.Contains(body, expectedTag) ||
		!strings.Contains(ownerListing, "/dav/actual") || !strings.Contains(ownerListing, expectedTag) {
		t.Fatal("approved reader cannot enumerate the same versioned subject", code)
	}
	bobCode, bobBody := call(t, "bob", bobPassword, "PUT", "/dav/another-subject", "private fixture for the other user")
	if bobCode != 201 {
		t.Fatal(bobCode, bobBody)
	}
	if code, body := call(t, "reader", readerPassword, "GET", "/dav/another-subject", ""); code != 404 {
		t.Fatal("reader can see an unapproved subject", code, body)
	}
	if code, body := call(t, "bob", bobPassword, "DELETE", "/dav/another-subject", ""); code != 204 {
		t.Fatal(code, body)
	}
	options, e := http.NewRequestWithContext(t.Context(), "OPTIONS", "https://"+spec.HTTPHost+"/dav/", nil)
	if e != nil {
		t.Fatal(e)
	}
	options.SetBasicAuth("reader", readerPassword)
	available, e := client.Do(options)
	if e != nil {
		t.Fatal(e)
	}
	available.Body.Close()
	if available.StatusCode != 200 || available.Header.Get("Allow") != "OPTIONS, PROPFIND, GET, HEAD" ||
		available.Header.Get("DAV") != "1" {
		t.Fatal("reader advertises write or locking support", available.StatusCode, available.Header)
	}
	for _, method := range []string{"PUT", "MKCOL", "DELETE", "MOVE", "COPY", "PROPPATCH", "LOCK", "UNLOCK"} {
		if code, body := call(t, "reader", readerPassword, method, "/dav/actual", "not permitted"); code != 403 {
			t.Fatal("reader can act as writer", method, code, body)
		}
	}
	if code, body := call(t, "fixture-owner", "synthetic enrolled server fixture", "GET", "/dav/actual", ""); code != 401 {
		t.Fatal("management identity bypass", code, body)
	}
	if code, body := call(t, "", "", "PUT", "/dav/anonymous", "denied"); code != 401 {
		t.Fatal("anonymous write", code, body)
	}
	curlFor := func(t *testing.T, user, password string) func(string, string, string, ...string) string {
		t.Helper()
		curl, err := exec.LookPath("curl")
		if err != nil {
			t.Fatal(err)
		}
		caFile := filepath.Join(t.TempDir(), "owned-ca.pem")
		if err := os.WriteFile(caFile, cert, 0600); err != nil {
			t.Fatal(err)
		}
		return func(method, path string, wantCode string, args ...string) string {
			t.Helper()
			base := []string{"-q", "--silent", "--show-error", "--noproxy", "*", "--max-time", "4",
				"--proto", "=https", "--cacert", caFile, "--resolve", "dav.test:" + port + ":127.0.0.1",
				"--user", user + ":" + password, "--request", method, "--write-out", "\n%{http_code}"}
			base = append(base, args...)
			base = append(base, "https://"+spec.HTTPHost+path)
			out, err := exec.CommandContext(t.Context(), curl, base...).CombinedOutput()
			i := bytes.LastIndexByte(out, '\n')
			if err != nil || i < 0 || string(out[i+1:]) != wantCode {
				t.Fatalf("stock curl %s %s: %q, %v", method, path, out, err)
			}
			return string(out[:i])
		}
	}
	stockCurl := func(t *testing.T, user, password string) func(string, string, string, ...string) string {
		t.Helper()
		if os.Getenv("HAPPY_WEBDAV_STOCK_CURL") != "1" {
			t.Skip("set HAPPY_WEBDAV_STOCK_CURL=1 to exercise the actual TLS listener with stock curl")
		}
		return curlFor(t, user, password)
	}
	t.Run("stock-curl-reader", func(t *testing.T) {
		invoke := stockCurl(t, "reader", readerPassword)
		const escaped = "/dav/%E6%96%87%E6%A1%A3%20Q4.txt"
		const contents = "stock-curl-range-payload"
		defer func() {
			if code, body := call(t, "alice", alicePassword, "DELETE", escaped, ""); code != 204 {
				t.Errorf("stock-curl fixture cleanup: %d %s", code, body)
			}
		}()
		if code, body := call(t, "alice", alicePassword, "PUT", escaped, contents); code != 201 {
			t.Fatal("fixture file not published", code, body)
		}
		listing := invoke("PROPFIND", "/dav/", "207", "--header", "Depth: 1")
		var responses struct {
			Hrefs []string `xml:"response>href"`
		}
		if err := xml.Unmarshal([]byte(listing), &responses); err != nil {
			t.Fatal("stock curl did not receive valid WebDAV multistatus XML", err)
		}
		found := false
		for _, href := range responses.Hrefs {
			found = found || href == escaped
		}
		if !found {
			t.Fatal("WebDAV listing omitted the UTF-8 file", responses.Hrefs)
		}
		if got := invoke("GET", escaped, "206", "--range", "6-9"); got != "curl" {
			t.Fatal("range bytes differ from approved file", got)
		}
		invoke("PUT", escaped, "403", "--data-binary", "forbidden overwrite")
		if got := invoke("GET", escaped, "200"); got != contents {
			t.Fatal("read-only denial did not preserve file bytes", got)
		}
	})
	t.Run("stock-curl-writer-move", func(t *testing.T) {
		writer := stockCurl(t, "alice", alicePassword)
		reader := stockCurl(t, "reader", readerPassword)
		const folder = "/dav/%E5%AD%A3%E5%BA%A6%20Q4"
		const source, collision, moved = folder + "/draft%20A.txt", folder + "/existing.txt", folder + "/final%20A.txt"
		const original, occupant = "approved stock curl draft", "do not replace the existing file"
		writer("MKCOL", folder, "201")
		defer writer("DELETE", folder, "204")
		writer("PUT", source, "201", "--data-binary", original)
		writer("PUT", collision, "201", "--data-binary", occupant)
		move := func(to, status string) {
			t.Helper()
			writer("MOVE", source, status, "--header", "Overwrite: F",
				"--header", "Destination: https://"+spec.HTTPHost+to)
		}
		move(collision, "412")
		if reader("GET", source, "200") != original || reader("GET", collision, "200") != occupant {
			t.Fatal("refused MOVE modified the source or existing destination")
		}
		move(moved, "201")
		reader("GET", source, "404")
		if reader("GET", moved, "200") != original || reader("GET", collision, "200") != occupant {
			t.Fatal("approved MOVE did not retain exact file bytes and the unrelated file")
		}
	})
	t.Run("stock-curl-stale-delete", func(t *testing.T) {
		writer := stockCurl(t, "alice", alicePassword)
		reader := stockCurl(t, "reader", readerPassword)
		const folder = "/dav/versioned-work"
		const document, sibling = folder + "/report.bin", folder + "/keep.bin"
		const initial, current, neighbor = "initial approved bytes", "newer approved revision", "unrelated file stays"
		writer("MKCOL", folder, "201")
		defer writer("DELETE", folder, "204")
		writer("PUT", document, "201", "--data-binary", initial)
		writer("PUT", sibling, "201", "--data-binary", neighbor)
		readVersion := func(contents string) string {
			t.Helper()
			capture := filepath.Join(t.TempDir(), "owned-response.headers")
			if got := reader("GET", document, "200", "--dump-header", capture); got != contents {
				t.Fatalf("unexpected version bytes: %q", got)
			}
			raw, err := os.ReadFile(capture)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(contents)))
			for _, line := range strings.Split(string(raw), "\r\n") {
				if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(name, "ETag") && strings.TrimSpace(value) == want {
					return want
				}
			}
			t.Fatal("WebDAV response omitted the expected strong validator")
			return ""
		}
		oldTag := readVersion(initial)
		writer("PUT", document, "204", "--header", "If-Match: "+oldTag, "--data-binary", current)
		currentTag := readVersion(current)
		writer("DELETE", document, "412", "--header", "If-Match: "+oldTag)
		writer("DELETE", document, "412", "--header", `If-None-Match: "unrelated"`, "--header", "If-None-Match: W/"+currentTag)
		readVersion(current)
		if got := reader("GET", sibling, "200"); got != neighbor {
			t.Fatal("refused deletion changed the neighboring file", got)
		}
		writer("DELETE", document, "204", "--header", "If-Match: "+currentTag)
		reader("GET", document, "404")
		if got := reader("GET", sibling, "200"); got != neighbor {
			t.Fatal("approved deletion changed the neighboring file", got)
		}
	})
	t.Run("offline-recovery-to-new-deployment", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("native offline recovery is currently Linux-only")
		}
		const persistedProperty = "reviewed-owned-recovery-note"
		patch := `<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:happy-owned"><D:set><D:prop><X:note>` + persistedProperty + `</X:note></D:prop></D:set></D:propertyupdate>`
		if code, body := call(t, "alice", "synthetic independent dav password", "PROPPATCH", "/dav/actual", patch); code != 207 {
			t.Fatal("could not commit DAV property fixture", code, body)
		}
		type recoveredMetadata struct {
			Href string
			ETag string
			Note string
		}
		var stockReader, stockWriter func(string, string, string, ...string) string
		readRecoveredMetadata := func() recoveredMetadata {
			t.Helper()
			// The stock client browses the collection as the actual approved
			// read-only subject; the version and note come from the server.
			body := stockReader("PROPFIND", "/dav/", "207", "--header", "Depth: 1",
				"--header", "Content-Type: application/xml",
				"--data-binary", `<D:propfind xmlns:D="DAV:" xmlns:X="urn:happy-owned"><D:prop><D:getetag/><X:note/></D:prop></D:propfind>`)
			var reply struct {
				Responses []struct {
					Href       string `xml:"href"`
					Properties []struct {
						Status string `xml:"status"`
						ETag   string `xml:"prop>getetag"`
						Note   string `xml:"prop>note"`
					} `xml:"propstat"`
				} `xml:"response"`
			}
			if err := xml.Unmarshal([]byte(body), &reply); err != nil {
				t.Fatal("invalid recovered catalog", err)
			}
			var got recoveredMetadata
			for _, row := range reply.Responses {
				if row.Href != "/dav/actual" {
					continue
				}
				if got.Href != "" {
					t.Fatal("duplicate restored file row")
				}
				got.Href = row.Href
				for _, prop := range row.Properties {
					if strings.Contains(prop.Status, " 200 ") {
						got.ETag += prop.ETag
						got.Note += prop.Note
					}
				}
			}
			if got != (recoveredMetadata{Href: "/dav/actual", ETag: expectedTag, Note: persistedProperty}) {
				t.Fatalf("stock reader did not see approved catalog metadata: %+v", got)
			}
			return got
		}
		var beforeRestore recoveredMetadata
		if os.Getenv("HAPPY_WEBDAV_RECOVERY_STOCK_CURL") == "1" {
			stockReader = curlFor(t, "reader", readerPassword)
			stockWriter = curlFor(t, "alice", alicePassword)
			beforeRestore = readRecoveredMetadata()
		}
		f.s.gateway.Close()
		transport.CloseIdleConnections()
		source := f.directory
		leaf, e := webdavservice.PrivateDirectoryName(resource.ResourceID)
		if e != nil {
			t.Fatal(e)
		}
		retained := filepath.Join(source, leaf, "g-"+strings.Repeat("6", 32))
		if e = os.Mkdir(retained, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(retained, "draft"), []byte("uncommitted fixture"), 0600); e != nil {
			t.Fatal(e)
		}
		rescued := t.TempDir()
		restored := t.TempDir()
		if e = os.Chmod(rescued, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.Chmod(restored, 0700); e != nil {
			t.Fatal(e)
		}
		callRecovery := func(action, digest string) (webdavservice.CommittedCopyReview, error) {
			output := ""
			if action == "copy" {
				output = rescued
			}
			if bin := os.Getenv("HAPPY_WEBDAV_RECOVERY_WITNESS_BINARY"); bin != "" {
				args := []string{"webdav-recover-copy", "--action=" + action, "--data=" + source, "--resource=" + resource.ResourceID}
				if action == "copy" {
					args = append(args, "--output="+output, "--approve="+digest)
				}
				raw, e := exec.CommandContext(t.Context(), bin, args...).Output()
				if e != nil {
					if len(raw) != 0 {
						t.Fatal("denied offline command emitted a receipt")
					}
					return webdavservice.CommittedCopyReview{}, e
				}
				var report struct {
					Action    string
					Directory string
					webdavservice.CommittedCopyReview
				}
				if e = json.Unmarshal(raw, &report); e != nil || report.Action != action || report.Directory != leaf {
					t.Fatal("operator receipt failed", e)
				}
				return report.CommittedCopyReview, nil
			}
			return core.RecoverNativeWebDAVCopy(t.Context(), source, output, resource.ResourceID, digest)
		}
		inspected, e := callRecovery("inspect", "")
		if e != nil || inspected.Skipped != 1 || inspected.Entries != 1 || inspected.Digest == "" {
			t.Fatal("inspection failed", inspected, e)
		}
		if _, e = callRecovery("copy", strings.Repeat("0", 64)); e == nil {
			t.Fatal("incorrect approval accepted")
		}
		out, e := os.ReadDir(rescued)
		if e != nil || len(out) != 0 {
			t.Fatal("rejected command left copied data", e)
		}
		copied, e := callRecovery("copy", inspected.Digest)
		if e != nil || copied != inspected {
			t.Fatal("copy failed", copied, e)
		}
		// This synthetic backup copies only the non-WebDAV deployment files. The
		// operator command never reads destination app state or repairs in place.
		e = filepath.WalkDir(source, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(source, p)
			if e != nil || rel == "." {
				return e
			}
			if rel == leaf {
				return filepath.SkipDir
			}
			if rel == "state.json.lock" {
				return nil
			}
			info, e := d.Info()
			if e != nil {
				return e
			}
			dst := filepath.Join(restored, rel)
			if info.IsDir() {
				return os.Mkdir(dst, info.Mode().Perm())
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("unexpected synthetic backup file")
			}
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			defer clear(b)
			return os.WriteFile(dst, b, info.Mode().Perm())
		})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.Rename(filepath.Join(rescued, leaf), filepath.Join(restored, leaf)); e != nil {
			t.Fatal(e)
		}
		policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
		if e != nil {
			t.Fatal(e)
		}
		newGateway, e := core.OpenWithOptions(filepath.Join(restored, "state.json"), core.OpenOptions{PasswordPolicy: policy})
		if e != nil {
			t.Fatal("could not reopen approved restored storage", e)
		}
		defer newGateway.Close()
		// Existing runtime authority intentionally does not survive restart.
		// Re-admit TLS key and the original two business usernames on the clone,
		// retaining the registry's existing subject IDs.
		principal, e := newGateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "owned-restore-session")
		if e != nil {
			t.Fatal(e)
		}
		restoredState, e := newGateway.Snapshot(principal)
		if e != nil {
			t.Fatal(e)
		}
		material, e := newGateway.StageFrontendTLSMaterial(principal, "dav-cert", restoredState.Version, privatePEM)
		if e != nil {
			t.Fatal(e)
		}
		tlsReview, e := newGateway.PreviewFrontendTLS(principal, core.FrontendTLSDraft{Listen: address, Certificate: "dav-cert", MaterialID: material.ID, Enabled: true, Version: restoredState.Version})
		if e != nil {
			t.Fatal(e)
		}
		if j, e := newGateway.ExecuteFrontendTLS(principal, tlsReview.ID, core.NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal("restaged listener unavailable", j, e)
		}
		authStage, e := newGateway.StageBusinessAuthUsers(t.Context(), principal, spec.Name, []core.BusinessAuthUserInput{
			{Username: "alice", Password: "synthetic independent dav password"}, {Username: "bob", Password: bobPassword}, {Username: "reader", Password: readerPassword}, {Username: "second-reader", Password: secondReaderPassword},
		})
		if e != nil {
			t.Fatal(e)
		}
		approved, e := newGateway.PreviewBusinessAuth(principal, spec, authStage.ID)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := newGateway.Execute(principal, approved.ID, core.NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal("restaged WebDAV authority unavailable", j, e)
		}
		if stockReader != nil {
			if after := readRecoveredMetadata(); after != beforeRestore {
				t.Fatalf("restored stock catalog differs: before=%+v after=%+v", beforeRestore, after)
			}
			if got := stockReader("GET", beforeRestore.Href, "200"); got != "private synthetic DAV payload" {
				t.Fatal("stock reader retrieved different recovered bytes", got)
			}
		}
		if code, body := call(t, "alice", "synthetic independent dav password", "GET", "/dav/actual", ""); code != 200 || body != "private synthetic DAV payload" {
			t.Fatal("read after restore", code, body)
		}
		if code, body := call(t, "reader", readerPassword, "GET", "/dav/actual", ""); code != 200 || body != "private synthetic DAV payload" {
			t.Fatal("read permission after restoring registry and credentials", code, body)
		}
		if code, body := call(t, "reader", readerPassword, "DELETE", "/dav/actual", ""); code != 403 {
			t.Fatal("restored reader became writable", code, body)
		}
		if code, body := call(t, "bob", "synthetic other independent dav password", "GET", "/dav/actual", ""); code != 404 {
			t.Fatal("lost user isolation", code, body)
		}
		find := `<D:propfind xmlns:D="DAV:" xmlns:X="urn:happy-owned"><D:prop><X:note/></D:prop></D:propfind>`
		if code, body := call(t, "alice", "synthetic independent dav password", "PROPFIND", "/dav/actual", find); code != 207 || !strings.Contains(body, persistedProperty) {
			t.Fatal("committed DAV properties not visible", code, body)
		}
		if code, body := call(t, "alice", "synthetic independent dav password", "PUT", "/dav/new", "new on rescued copy"); code != 201 {
			t.Fatal("write after restore", code, body)
		}
		if code, body := call(t, "alice", "synthetic independent dav password", "GET", "/dav/new", ""); code != 200 || body != "new on rescued copy" {
			t.Fatal("readback after restore", code, body)
		}
		if _, e = os.Stat(filepath.Join(retained, "draft")); e != nil {
			t.Fatal("original evidence changed", e)
		}
		if stockReader != nil {
			if got := stockWriter("GET", "/dav/new", "200"); got != "new on rescued copy" {
				t.Fatal("stock writer did not see its new file on the restored deployment", got)
			}
			if got := stockReader("GET", "/dav/new", "200"); got != "new on rescued copy" {
				t.Fatal("independent stock reader did not see the newly created file", got)
			}
		}
		rebind := func(users []core.BusinessAuthUserInput) {
			t.Helper()
			stage, e := newGateway.StageBusinessAuthUsers(t.Context(), principal, spec.Name, users)
			if e != nil {
				t.Fatal(e)
			}
			review, e := newGateway.PreviewBusinessAuth(principal, spec, stage.ID)
			if e != nil {
				t.Fatal(e)
			}
			if j, e := newGateway.Execute(principal, review.ID, core.NewID()); e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
		}
		if code, body := call(t, "second-reader", secondReaderPassword, "GET", "/dav/actual", ""); code != 200 {
			t.Fatal("second separately approved reader cannot read", code, body)
		}
		retain := []core.BusinessAuthUserInput{{Username: "alice", Password: alicePassword}, {Username: "reader", Password: readerPassword}, {Username: "bob", Password: bobPassword}}
		rebind(retain)
		if code, body := call(t, "second-reader", secondReaderPassword, "GET", "/dav/actual", ""); code < 400 {
			t.Fatal("revoked reader retained access", code, body)
		}
		rebind(append(retain, core.BusinessAuthUserInput{Username: "second-reader", Password: secondReaderPassword}))
		if code, body := call(t, "second-reader", secondReaderPassword, "GET", "/dav/actual", ""); code < 400 {
			t.Fatal("re-entered credentials reclaimed a retired reader", code, body)
		}
		if code, body := call(t, "reader", readerPassword, "GET", "/dav/actual", ""); code != 200 || body != "private synthetic DAV payload" {
			t.Fatal("removing one reader revoked a different reader", code, body)
		}
		rebind([]core.BusinessAuthUserInput{{Username: "reader", Password: readerPassword}, {Username: "bob", Password: bobPassword}})
		if code, body := call(t, "reader", readerPassword, "GET", "/dav/actual", ""); code < 400 {
			t.Fatal("reader retained access after writer removed", code, body)
		}
		rebind([]core.BusinessAuthUserInput{{Username: "alice", Password: alicePassword}, {Username: "reader", Password: readerPassword}, {Username: "bob", Password: bobPassword}})
		if code, body := call(t, "reader", readerPassword, "GET", "/dav/actual", ""); code < 400 {
			t.Fatal("recreating writer recovered retired shared authority", code, body)
		}

	})
}

func TestWebDAVHTTPBusyBudgetAndActualSessionRetirement(t *testing.T) {
	f := webdavManagementServer(t)
	for i := 0; i < cap(f.s.webdavControls); i++ {
		f.s.webdavControls <- struct{}{}
	}
	if r := f.command(t, "/api/webdav/resources", map[string]any{}); r.status != 429 {
		t.Fatal(r.status, string(r.body))
	}
	for i := 0; i < cap(f.s.webdavControls); i++ {
		<-f.s.webdavControls
	}
	if r := f.command(t, "/api/webdav/resources", map[string]any{}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if r := f.json(t, "/api/logout", map[string]any{}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if r := f.command(t, "/api/webdav/resources", map[string]any{}); r.status != 401 {
		t.Fatal("retired session retained resource authority", r.status, string(r.body))
	}
}
