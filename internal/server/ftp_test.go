package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	client "github.com/jlaffaye/ftp"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ftpHTTPFixture(t *testing.T) (*fileServerFixture, []byte, []byte) {
	t.Helper()
	directory, e := os.MkdirTemp(".", "ftp-owned-http-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	path := filepath.Join(directory, "state.json")
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	private, _ := book.MarshalPrivate()
	raw, _ := json.Marshal(map[string]any{"schema": 3, "version": 0, "appliedVersion": 0, "writeBlocked": false, "services": []any{}, "snapshots": []any{}, "jobs": []any{}, "audit": []any{}, "runtime": map[string]string{}, "idempotencyKeys": map[string]string{}, "identity": json.RawMessage(private)})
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
	s := New(g, "unused", ts.Listener.Addr().String(), nil)
	ts.Config.Handler = s
	ts.Start()
	t.Cleanup(ts.Close)
	f := &fileServerFixture{s: s, ts: ts}
	f.login(t, "fixture-owner")
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "ftp-certificate-seed")
	if e != nil {
		t.Fatal(e)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1726), Subject: pkix.Name{CommonName: "business.test"}, DNSNames: []string{"business.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	review, e := g.PreviewPublicCertificate(p, "ftp-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, review.ID, "ftp-http-public-cert"); e != nil {
		t.Fatal(e)
	}
	return f, cert, keyPEM
}
func ftpHTTPPort(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().String()
}
func ftpHTTPWait(t *testing.T, f *fileServerFixture, want string) core.FTPStatus {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		r := f.call(t, "GET", "/api/ftp/status", nil, "")
		var value core.FTPStatus
		if r.status != 200 || json.Unmarshal(r.body, &value) != nil {
			t.Fatal(r.status, string(r.body))
		}
		if len(value.Services) > 0 && value.Services[0].Runtime == want {
			return value
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("HTTP FTP state not reached", want)
	return core.FTPStatus{}
}
func TestFTPHTTPApprovedBusinessTLSUploadDownloadAndStop(t *testing.T) {
	f, cert, key := ftpHTTPFixture(t)
	defer clear(key)
	r := f.json(t, "/api/ftp/stage-credentials", map[string]any{"name": "private-ftp", "users": []map[string]string{{"username": "alice", "password": "independently provisioned FTP secret"}}})
	var auth core.BusinessAuthStage
	if r.status != 200 || json.Unmarshal(r.body, &auth) != nil {
		t.Fatal("stage", r.status, string(r.body))
	}
	r = f.call(t, "GET", "/api/state", nil, "")
	var state struct {
		Version uint64 `json:"version"`
	}
	_ = json.Unmarshal(r.body, &state)
	r = f.json(t, "/api/ftp/stage-tls", map[string]any{"name": "private-ftp", "certificate": "ftp-cert", "version": state.Version, "keyPEM": string(key)})
	var material struct {
		ID string `json:"id"`
	}
	if r.status != 200 || json.Unmarshal(r.body, &material) != nil {
		t.Fatal("TLS", r.status, string(r.body))
	}
	dataPort := netip.MustParseAddrPort(ftpHTTPPort(t)).Port()
	draft := core.FTPDraft{Name: "private-ftp", Config: ftpservice.Config{ControlListen: ftpHTTPPort(t), PassiveFirst: int(dataPort), PassiveLast: int(dataPort), AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, AuthStageID: auth.ID, MaterialID: material.ID, Certificate: "ftp-cert"}
	conflict := draft
	controlPort := int(netip.MustParseAddrPort(draft.Config.ControlListen).Port())
	conflict.Config.PassiveFirst, conflict.Config.PassiveLast = controlPort, controlPort
	r = f.json(t, "/api/ftp/preview", conflict)
	if r.status != 400 || !bytes.Contains(r.body, []byte("ftp_invalid")) {
		t.Fatal("overlapping FTPS ports must be rejected in owner review", r.status, string(r.body))
	}
	r = f.json(t, "/api/ftp/preview", draft)
	var review core.FTPReview
	if r.status != 200 || json.Unmarshal(r.body, &review) != nil {
		t.Fatal("review", r.status, string(r.body))
	}
	r = f.json(t, "/api/ftp/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "ftp-http-start"})
	if r.status != 400 {
		t.Fatal("unconfirmed FTP execute", r.status)
	}
	r = f.json(t, "/api/ftp/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "ftp-http-start", "confirm": true})
	if r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	status := ftpHTTPWait(t, f, "listening")
	checkOccupancy := func(control *int, passive int) {
		t.Helper()
		r := f.call(t, "GET", "/api/ftp/status", nil, "")
		var status struct {
			Services []struct {
				Occupancy *struct {
					ControlConnections   int
					PassivePortsReserved int
				}
			}
		}
		if r.status != 200 || json.Unmarshal(r.body, &status) != nil || len(status.Services) != 1 {
			t.Fatal("owned FTPS status unavailable")
		}
		occupancy := status.Services[0].Occupancy
		if control == nil {
			if occupancy != nil {
				t.Fatal("stopped service reported live occupancy")
			}
		} else if occupancy == nil || occupancy.ControlConnections != *control || occupancy.PassivePortsReserved != passive {
			t.Fatalf("unexpected live FTPS occupancy: %+v", occupancy)
		}
	}
	zero, one := 0, 1
	checkOccupancy(&zero, 0)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	c, e := client.Dial(draft.Config.ControlListen, client.DialWithTimeout(2*time.Second), client.DialWithExplicitTLS(&tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(8)}))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Quit()
	if e = c.Login("alice", "independently provisioned FTP secret"); e != nil {
		t.Fatal(e)
	}
	checkOccupancy(&one, 0)
	payload := []byte("owned HTTP-approved FTPS bytes\x00")
	if e = c.Stor("/owned.bin", bytes.NewReader(payload)); e != nil {
		t.Fatal(e)
	}
	download, e := c.Retr("/owned.bin")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(download)
	if closeErr := download.Close(); e != nil || closeErr != nil || !bytes.Equal(body, payload) {
		t.Fatal(e, closeErr)
	}
	r = f.json(t, "/api/ftp/stop-preview", map[string]any{"name": draft.Name, "version": status.Version})
	if r.status != 200 || json.Unmarshal(r.body, &review) != nil {
		t.Fatal(r.status, string(r.body))
	}
	r = f.json(t, "/api/ftp/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "ftp-http-stop", "confirm": true})
	if r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	ftpHTTPWait(t, f, "stopped")
	checkOccupancy(nil, 0)
	r = f.json(t, "/api/ftp/receipt", map[string]string{"planId": review.ID, "digest": review.Digest})
	var job core.Job
	if r.status != 200 || json.Unmarshal(r.body, &job) != nil || job.Status != "succeeded" {
		t.Fatal("receipt", r.status, string(r.body))
	}
}

func TestFTPHTTPStrictOwnerOriginAndClosedCommands(t *testing.T) {
	f := fileManagementServer(t, nil)
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/api/ftp/status?extra=1", "", 400}, {"GET", "/api/ftp/%73tatus", "", 400}, {"HEAD", "/api/ftp/status", "", 405}, {"POST", "/api/ftp/absent", "{}", 404},
		{"POST", "/api/ftp/execute", `{"planId":"x","digest":"x","key":"abc","confirm":false}`, 400}, {"POST", "/api/ftp/execute", `{"planId":"x","digest":"x","key":"abc","Confirm":true}`, 400},
		{"POST", "/api/ftp/receipt", `{"planId":"x","digest":"x","key":"must-not-be-read"}`, 400}, {"POST", "/api/ftp/receipt", `{"planId":"x","planId":"y","digest":"x"}`, 400},
		{"POST", "/api/ftp/cancel", `{"planId":null}`, 400}, {"POST", "/api/ftp/cancel", `{"planId":"\ud800"}`, 400},
		{"POST", "/api/ftp/stage-credentials", `{"name":"private","users":[{"username":"alice","Password":"x"}]}`, 400},
		{"POST", "/api/ftp/stage-credentials", `{"name":"private","users":[{"username":"alice","password":"x","path":"/home"}]}`, 400},
		{"POST", "/api/ftp/stage-tls", `{"name":"private","certificate":"ftp-cert","version":1,"keyPEM":"","path":"/private-key"}`, 400},
	} {
		media := ""
		if tc.method == "POST" {
			media = "application/json"
		}
		r := f.call(t, tc.method, tc.path, []byte(tc.body), media)
		if r.status != tc.want {
			t.Fatalf("%s %s %d %s", tc.method, tc.path, r.status, r.body)
		}
	}
	stamp := f.stamp
	f.stamp = ""
	if r := f.call(t, "GET", "/api/ftp/status", nil, ""); r.status != 401 {
		t.Fatal("unstamped session", r.status)
	}
	f.stamp = stamp
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/ftp/cancel", strings.NewReader(`{"planId":"x"}`))
	req.Header.Set("Origin", "http://other.invalid")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Happy-Session", stamp)
	req.AddCookie(f.cookie)
	if r := f.send(t, req); r.status != 403 {
		t.Fatal("cross-origin", r.status)
	}
	req, _ = http.NewRequest("GET", f.ts.URL+"/api/ftp/status", nil)
	req.Host = "other.invalid"
	req.Header.Set("X-Happy-Session", stamp)
	req.AddCookie(f.cookie)
	if r := f.send(t, req); r.status != 403 {
		t.Fatal("wrong Host", r.status)
	}
	f.login(t, "scoped-owner")
	if r := f.call(t, "GET", "/api/ftp/status", nil, ""); r.status != 403 {
		t.Fatal("scoped owner bypassed object gate", r.status)
	}
}
