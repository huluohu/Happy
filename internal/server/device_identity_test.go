package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
)

type deviceHTTPSClient struct {
	client               *http.Client
	origin, stamp, owner string
}
type deviceHTTPSReply struct {
	status  int
	body    []byte
	cookies []*http.Cookie
	tls     uint16
}

func (c *deviceHTTPSClient) call(t *testing.T, path string, value any) deviceHTTPSReply {
	t.Helper()
	return c.callWithHeaders(t, path, value, nil)
}

func (c *deviceHTTPSClient) callWithHeaders(t *testing.T, path string, value any, headers map[string]string) deviceHTTPSReply {
	t.Helper()
	method := "GET"
	var body io.Reader
	if value != nil {
		method = "POST"
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		body = bytes.NewReader(raw)
	}
	r, e := http.NewRequest(method, c.origin+path, body)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", c.origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if value != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.stamp != "" {
		r.Header.Set("X-Happy-Session", c.stamp)
	}
	if c.owner != "" {
		r.Header.Set("X-Happy-Owner", c.owner)
	}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	response, e := c.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if e != nil {
		t.Fatal(e)
	}
	version := uint16(0)
	if response.TLS != nil {
		version = response.TLS.Version
	}
	return deviceHTTPSReply{response.StatusCode, raw, response.Cookies(), version}
}
func (c *deviceHTTPSClient) refresh(t *testing.T) {
	t.Helper()
	c.stamp = ""
	c.owner = ""
	response := c.call(t, "/api/state", nil)
	var v struct {
		SessionStamp string `json:"sessionStamp"`
		OwnerStamp   string `json:"ownerStamp"`
	}
	if response.status != 200 || json.Unmarshal(response.body, &v) != nil || v.SessionStamp == "" || v.OwnerStamp == "" {
		t.Fatal("current HTTPS session unavailable", response.status, string(response.body))
	}
	c.stamp = v.SessionStamp
	c.owner = v.OwnerStamp
}
func (c *deviceHTTPSClient) cookie(t *testing.T) string {
	t.Helper()
	u, _ := url.Parse(c.origin)
	for _, v := range c.client.Jar.Cookies(u) {
		if v.Name == core.ManagementCookieName {
			return v.Value
		}
	}
	return ""
}
func deviceHTTPSFixture(t *testing.T, enabled ...bool) (*Server, *deviceHTTPSClient, *deviceHTTPSClient) {
	return deviceHTTPSFixtureAccountsReview(t, enabled)
}
func deviceHTTPSFixtureAccountsReview(t *testing.T, enabled []bool, accounts ...identity.Account) (*Server, *deviceHTTPSClient, *deviceHTTPSClient) {
	t.Helper()
	old := enrolledFixture(t, accounts...)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	origin := "https://localhost:" + port
	s, e := NewWithOrigin(old.gateway, "unused-bootstrap", origin, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.gateway.ConfigurePasskeys(passkey.Config{Origin: origin, RPID: "localhost"}); e != nil {
		t.Fatal(e)
	}
	if len(enabled) == 0 || enabled[0] {
		if e = s.gateway.ConfigureDeviceAuthorization(); e != nil {
			t.Fatal(e)
		}
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(121), Subject: pkix.Name{CommonName: "Owned M18 test CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(122), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(keyDER)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	certificate, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.Listener.Close()
	ts.Listener = listener
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})) {
		t.Fatal("owned CA")
	}
	newClient := func() *deviceHTTPSClient {
		jar, _ := cookiejar.New(nil)
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "localhost:"+port {
				return nil, fmt.Errorf("nonowned destination refused")
			}
			return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &deviceHTTPSClient{client: &http.Client{Transport: transport, Jar: jar, Timeout: 10 * time.Second}, origin: origin}
	}
	return s, newClient(), newClient()
}
func deviceOwnerPrimaryKey(t *testing.T, c *deviceHTTPSClient) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	if r := c.call(t, "/api/passkey/mode", nil); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if r := c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	c.refresh(t)
	response := c.call(t, "/api/passkey/enroll-begin", map[string]string{"currentPassword": "synthetic enrolled server fixture", "label": "Original owner primary key"})
	var begin passkey.Registration
	if response.status != 200 || json.Unmarshal(response.body, &begin) != nil {
		t.Fatal("primary registration", response.status, string(response.body))
	}
	raw, key, id := httpPKRegistration(t, begin.Options.Response.Challenge.String(), c.origin, 5)
	response = c.call(t, "/api/passkey/enroll-preview", map[string]any{"attemptId": begin.ID, "response": json.RawMessage(raw)})
	var plan core.PasskeyPlan
	if response.status != 200 || json.Unmarshal(response.body, &plan) != nil {
		t.Fatal(response.status, string(response.body))
	}
	if response = c.call(t, "/api/passkey/execute", map[string]any{"planId": plan.ID, "key": "owner-primary-key-enroll", "confirm": true}); response.status != 200 {
		t.Fatal(response.status, string(response.body))
	}
	if response = c.call(t, "/api/logout", struct{}{}); response.status != 200 {
		t.Fatal(response.status, string(response.body))
	}
	c.stamp = ""
	c.owner = ""
	return key, id
}
func deviceHTTPSPasskeyLogin(t *testing.T, c *deviceHTTPSClient, key *ecdsa.PrivateKey, id []byte, count uint32) {
	t.Helper()
	c.stamp = ""
	c.owner = ""
	if r := c.call(t, "/api/passkey/mode", nil); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	response := c.call(t, "/api/passkey/login-begin", map[string]string{"username": "fixture-owner"})
	var assertion passkey.Assertion
	if response.status != 200 || json.Unmarshal(response.body, &assertion) != nil {
		t.Fatal("fresh HTTPS assertion", response.status, string(response.body))
	}
	raw := httpPKAssertion(t, key, id, assertion.Options.Response.Challenge.String(), c.origin, count, 5)
	response = c.call(t, "/api/passkey/login-finish", map[string]any{"attemptId": assertion.ID, "response": json.RawMessage(raw)})
	if response.status != 200 {
		t.Fatal("HTTPS login", response.status, string(response.body))
	}
	found := false
	for _, cookie := range response.cookies {
		if cookie.Name == core.ManagementCookieName {
			found = cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteStrictMode
		}
	}
	if !found || response.tls < tls.VersionTLS12 {
		t.Fatal("management session not protected by genuine TLS")
	}
	c.refresh(t)
}
func TestDeviceIdentityTwoOwnedHTTPSClientsApprovalUseAndRevoke(t *testing.T) {
	_, owner, device := deviceHTTPSFixture(t)
	ownerKey, ownerID := deviceOwnerPrimaryKey(t, owner)
	mode := device.call(t, "/api/device-identity/mode", nil)
	if mode.status != 200 {
		t.Fatal("new-device mode", mode.status, string(mode.body))
	}
	response := device.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Owned second HTTPS device"})
	var begin core.DeviceRegistration
	if response.status != 200 || json.Unmarshal(response.body, &begin) != nil {
		t.Fatal("new-device request", response.status, string(response.body))
	}
	raw, key, id := httpPKRegistration(t, begin.Registration.Options.Response.Challenge.String(), device.origin, 5)
	response = device.call(t, "/api/device-identity/request/register", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)})
	var proving core.DeviceProofChallenge
	if response.status != 200 || json.Unmarshal(response.body, &proving) != nil {
		t.Fatal(response.status, string(response.body))
	}
	proof := httpPKAssertion(t, key, id, proving.Assertion.Options.Response.Challenge.String(), device.origin, 1, 5)
	response = device.call(t, "/api/device-identity/request/prove", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(proof)})
	var ready core.DeviceRequestStatus
	if response.status != 200 || json.Unmarshal(response.body, &ready) != nil || ready.State != "ready" {
		t.Fatal(response.status, string(response.body))
	}
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("pending obtained API access", r.status)
	}
	// Owner logs in with an existing key AFTER the candidate becomes ready. Its
	// normal counter update must not silently destroy another device's request.
	deviceHTTPSPasskeyLogin(t, owner, ownerKey, ownerID, 1)
	response = owner.call(t, "/api/device-identity/approve/preview", map[string]string{"code": ready.Code, "expiresAt": time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")})
	var review core.DeviceAuthorizationReview
	if response.status != 200 || json.Unmarshal(response.body, &review) != nil || review.KeyDigest != ready.KeyDigest || review.Role != "owner" || review.Scoped {
		t.Fatal("accurate explicit approval", response.status, string(response.body))
	}
	command := map[string]any{"planId": review.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": false}
	if r := owner.call(t, "/api/device-identity/execute", command); r.status != 400 {
		t.Fatal("missing Continue accepted", r.status)
	}
	command["confirm"] = true
	response = owner.call(t, "/api/device-identity/execute", command)
	var job core.Job
	if response.status != 200 || json.Unmarshal(response.body, &job) != nil || job.Operation != "identity.device.approve" || job.Status != "succeeded" || job.Service != review.DeviceID {
		t.Fatal(response.status, string(response.body))
	}
	receipt := owner.call(t, "/api/device-identity/receipt", map[string]string{"planId": review.ID})
	if receipt.status != 200 || !bytes.Equal(receipt.body, response.body) {
		t.Fatal("exact HTTPS approval receipt", receipt.status, string(receipt.body))
	}
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("approval/poll implicitly issued API session", r.status)
	}
	if late := owner.call(t, "/api/device-identity/cancel", map[string]string{"planId": review.ID}); late.status != 409 {
		t.Fatal("late owner cancel falsely claims accepted grant was cancelled", late.status, string(late.body))
	}
	repeated := owner.call(t, "/api/device-identity/execute", command)
	if repeated.status != 200 || !bytes.Equal(repeated.body, response.body) {
		t.Fatal("execute retry made another grant", repeated.status, string(repeated.body))
	}
	pageReply := owner.call(t, "/api/device-identity/devices", map[string]uint64{"offset": 0, "version": 0})
	var page core.DeviceAuthorizationsPage
	if pageReply.status != 200 || json.Unmarshal(pageReply.body, &page) != nil || len(page.Devices) != 1 || page.Devices[0].ID != review.DeviceID || !page.Devices[0].Active {
		t.Fatal("own list", pageReply.status, string(pageReply.body))
	}

	poll := device.call(t, "/api/device-identity/request/status", map[string]string{"requestId": begin.RequestID})
	if poll.status != 200 || json.Unmarshal(poll.body, &ready) != nil || ready.State != "approved" || len(poll.cookies) != 0 {
		t.Fatal("poll must report only", poll.status, string(poll.body))
	}

	lateCandidate := device.call(t, "/api/device-identity/request/cancel", map[string]string{"requestId": begin.RequestID})
	if lateCandidate.status != 200 || json.Unmarshal(lateCandidate.body, &ready) != nil || ready.State != "approved" {
		t.Fatal("late candidate cancel", lateCandidate.status, string(lateCandidate.body))
	}
	deviceHTTPSPasskeyLogin(t, device, key, id, 2)
	if owner.cookie(t) == "" || device.cookie(t) == "" || owner.cookie(t) == device.cookie(t) {
		t.Fatal("old owner session moved to another device")
	}
	response = owner.call(t, "/api/device-identity/revoke/preview", map[string]string{"deviceId": review.DeviceID})
	var revoke core.DeviceAuthorizationReview
	if response.status != 200 || json.Unmarshal(response.body, &revoke) != nil {
		t.Fatal(response.status, string(response.body))
	}
	response = owner.call(t, "/api/device-identity/execute", map[string]any{"planId": revoke.ID, "key": "k-" + strings.Repeat("b", 32), "confirm": true})
	if response.status != 200 {
		t.Fatal(response.status, string(response.body))
	}
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("revoked device still uses management API", r.status)
	}
	if r := owner.call(t, "/api/state", nil); r.status != 200 {
		t.Fatal("unrelated primary key was revoked", r.status)
	}
}

func (c *deviceHTTPSClient) raw(t *testing.T, path, body string, change func(*http.Request)) deviceHTTPSReply {
	t.Helper()
	r, e := http.NewRequest("POST", c.origin+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", c.origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	if c.stamp != "" {
		r.Header.Set("X-Happy-Session", c.stamp)
	}
	if c.owner != "" {
		r.Header.Set("X-Happy-Owner", c.owner)
	}
	if change != nil {
		change(r)
	}
	response, e := c.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if e != nil {
		t.Fatal(e)
	}
	return deviceHTTPSReply{status: response.StatusCode, body: raw, cookies: response.Cookies(), tls: response.TLS.Version}
}
func TestDeviceIdentityHTTPSIngressAndBrowserBinding(t *testing.T) {
	_, device, foreign := deviceHTTPSFixture(t)
	if r := device.call(t, "/api/device-identity/mode", nil); r.status != 200 {
		t.Fatal(r.status)
	}
	beginReply := device.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Owned candidate"})
	var begin core.DeviceRegistration
	if beginReply.status != 200 || json.Unmarshal(beginReply.body, &begin) != nil {
		t.Fatal(beginReply.status, string(beginReply.body))
	}
	body := `{"requestId":"` + begin.RequestID + `"}`
	tests := []struct {
		name, path, body string
		status           int
		change           func(*http.Request)
	}{
		{name: "foreign-origin", status: 403, change: func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") }},
		{name: "missing-origin", status: 403, change: func(r *http.Request) { r.Header.Del("Origin") }},
		{name: "duplicate-origin", status: 403, change: func(r *http.Request) { r.Header.Add("Origin", device.origin) }},
		{name: "native-host", status: 403, change: func(r *http.Request) { r.Host = "foreign.invalid" }},
		{name: "forwarded-cannot-change-host", status: 403, change: func(r *http.Request) {
			r.Host = "foreign.invalid"
			r.Header.Set("Forwarded", "host=localhost;proto=https")
			r.Header.Set("X-Forwarded-Host", strings.TrimPrefix(device.origin, "https://"))
		}},
		{name: "cross-site", status: 403, change: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "query", path: "/api/device-identity/request/status?x=1", status: 400},
		{name: "escaped-path", path: "/api/device-identity/request/%73tatus", status: 400},
		{name: "range", status: 416, change: func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }},
		{name: "encoding", status: 415, change: func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{name: "case-alias", body: `{"RequestId":"` + begin.RequestID + `"}`, status: 400},
		{name: "duplicate-key", body: `{"requestId":"` + begin.RequestID + `","requestId":"` + begin.RequestID + `"}`, status: 400},
		{name: "unknown-key", body: `{"requestId":"` + begin.RequestID + `","browser":"claimed"}`, status: 400},
		{name: "null", body: `{"requestId":null}`, status: 400},
		{name: "trailing", body: body + `{}`, status: 400},
		{name: "oversize", body: `{"requestId":"` + strings.Repeat("x", 70000) + `"}`, status: 400},
		{name: "unexpected-response", body: `{"requestId":"` + begin.RequestID + `","response":{}}`, status: 400},
		{name: "duplicate-intent", status: 401, change: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: loginIntentCookie, Value: strings.Repeat("a", 64)})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if path == "" {
				path = "/api/device-identity/request/status"
			}
			raw := tt.body
			if raw == "" {
				raw = body
			}
			r := device.raw(t, path, raw, tt.change)
			if r.status != tt.status {
				t.Fatalf("got %d want %d: %s", r.status, tt.status, r.body)
			}
		})
	}
	// No lease, then a distinct valid lease, must reveal neither the request nor
	// its existence and must not consume the legitimate candidate.
	if r := foreign.raw(t, "/api/device-identity/request/status", body, nil); r.status != 401 {
		t.Fatal(r.status, string(r.body))
	}
	foreign.call(t, "/api/device-identity/mode", nil)
	if r := foreign.raw(t, "/api/device-identity/request/status", body, nil); r.status != 401 {
		t.Fatal(r.status, string(r.body))
	}
	r := device.raw(t, "/api/device-identity/request/status", body, nil)
	if r.status != 200 || strings.Contains(string(r.body), "Happy account") {
		t.Fatal(r.status, string(r.body))
	}
	if r = device.raw(t, "/api/device-identity/request/status", body, nil); r.status != 429 || !strings.Contains(string(r.body), "slow_down") {
		t.Fatal("poll budget", r.status, string(r.body))
	}
}
func TestDeviceIdentityRateBudgetNeverExceedsBound(t *testing.T) {
	s := &Server{}
	for i := 0; i < 400; i++ {
		r := httptest.NewRequest("POST", "https://localhost/", nil)
		r.RemoteAddr = fmt.Sprintf("127.0.%d.%d:1234", i/250, (i%250)+1)
		s.deviceRate(r, "request", fmt.Sprint(i), 32)
	}
	s.mu.Lock()
	n := len(s.deviceRates)
	s.mu.Unlock()
	if n > 256 {
		t.Fatal("admission map exceeded fixed bound", n)
	}
}

func TestDeviceIdentityHTTPSOwnerStampsClosedControlsAndDefaultOff(t *testing.T) {
	_, owner, _ := deviceHTTPSFixture(t, false)
	key, id := deviceOwnerPrimaryKey(t, owner)
	deviceHTTPSPasskeyLogin(t, owner, key, id, 1)
	mode := owner.call(t, "/api/device-identity/mode", nil)
	if mode.status != 200 || string(mode.body) != "{\"available\":false}\n" || len(mode.cookies) != 0 {
		t.Fatal("default-off native mode", mode.status, string(mode.body))
	}
	list := owner.call(t, "/api/device-identity/devices", map[string]uint64{"offset": 0, "version": 0})
	var page core.DeviceAuthorizationsPage
	if list.status != 200 || json.Unmarshal(list.body, &page) != nil || page.Available || len(page.Devices) != 0 {
		t.Fatal("disabled read-only own list", list.status, string(list.body))
	}
	if r := owner.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Disabled"}); r.status != 503 {
		t.Fatal("default-off admitted candidate", r.status)
	}
	body := `{"offset":0,"version":0}`
	tests := []struct {
		name, body string
		status     int
		change     func(*http.Request)
	}{
		{name: "missing-owner", status: 401, change: func(r *http.Request) { r.Header.Del("X-Happy-Owner") }},
		{name: "old-owner", status: 401, change: func(r *http.Request) { r.Header.Set("X-Happy-Owner", "old") }},
		{name: "duplicate-owner", status: 401, change: func(r *http.Request) { r.Header.Add("X-Happy-Owner", owner.owner) }},
		{name: "missing-session", status: 401, change: func(r *http.Request) { r.Header.Del("X-Happy-Session") }},
		{name: "old-session", status: 401, change: func(r *http.Request) { r.Header.Set("X-Happy-Session", "old") }},
		{name: "duplicate-session", status: 401, change: func(r *http.Request) { r.Header.Add("X-Happy-Session", owner.stamp) }},
		{name: "null-version", body: `{"offset":0,"version":null}`, status: 400},
		{name: "case-version", body: `{"offset":0,"Version":0}`, status: 400},
		{name: "duplicate-version", body: `{"offset":0,"version":0,"version":0}`, status: 400},
		{name: "unknown", body: `{"offset":0,"version":0,"account":"other"}`, status: 400},
		{name: "missing-offset", body: `{"version":0}`, status: 400},
		{name: "negative-offset", body: `{"offset":-1,"version":0}`, status: 400},
		{name: "fractional-offset", body: `{"offset":0.5,"version":0}`, status: 400},
		{name: "unsafe-version", body: `{"offset":0,"version":9007199254740992}`, status: 400},
		{name: "body-limit", body: `{"offset":0,"version":0,"padding":"` + strings.Repeat("x", 4200) + `"}`, status: 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.body
			if raw == "" {
				raw = body
			}
			r := owner.raw(t, "/api/device-identity/devices", raw, tt.change)
			if r.status != tt.status {
				t.Fatalf("got %d want %d: %s", r.status, tt.status, r.body)
			}
		})
	}
	if r := owner.call(t, "/api/state", nil); r.status != 200 {
		t.Fatal("disabled device feature damaged ordinary M17 session", r.status)
	}
}
func TestDeviceIdentityHTTPSWrongPrivateKeyReplayRenewalAndLogout(t *testing.T) {
	s, device, _ := deviceHTTPSFixture(t)
	device.call(t, "/api/device-identity/mode", nil)
	response := device.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Candidate"})
	var begin core.DeviceRegistration
	if response.status != 200 || json.Unmarshal(response.body, &begin) != nil {
		t.Fatal(response.status, string(response.body))
	}
	raw, key, id := httpPKRegistration(t, begin.Registration.Options.Response.Challenge.String(), device.origin, 5)
	response = device.call(t, "/api/device-identity/request/register", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)})
	var proof core.DeviceProofChallenge
	if response.status != 200 || json.Unmarshal(response.body, &proof) != nil {
		t.Fatal(response.status, string(response.body))
	}
	wrong, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signature := httpPKAssertion(t, wrong, id, proof.Assertion.Options.Response.Challenge.String(), device.origin, 1, 5)
	if r := device.call(t, "/api/device-identity/request/prove", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(signature)}); r.status != 401 {
		t.Fatal("wrong key granted ready", r.status, string(r.body))
	}
	correct := httpPKAssertion(t, key, id, proof.Assertion.Options.Response.Challenge.String(), device.origin, 1, 5)
	if r := device.call(t, "/api/device-identity/request/prove", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(correct)}); r.status != 401 {
		t.Fatal("failed challenge replay survived", r.status, string(r.body))
	}
	second := device.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Renewed request"})
	var renewed core.DeviceRegistration
	if second.status != 200 || json.Unmarshal(second.body, &renewed) != nil {
		t.Fatal(second.status, string(second.body))
	}
	if r := device.call(t, "/api/device-identity/request/register", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)}); r.status != 401 {
		t.Fatal("old lease revived", r.status)
	}
	if r := device.call(t, "/api/device-identity/request/status", map[string]string{"requestId": renewed.RequestID}); r.status != 200 {
		t.Fatal("renewal damaged fresh candidate", r.status, string(r.body))
	}
	if r := device.call(t, "/api/logout", struct{}{}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if r := device.call(t, "/api/device-identity/request/status", map[string]string{"requestId": renewed.RequestID}); r.status != 401 {
		t.Fatal("logout left candidate lease usable", r.status)
	}
	s.mu.Lock()
	n := len(s.deviceRequests)
	s.mu.Unlock()
	if n != 0 {
		t.Fatal("logout retained candidate broker", n)
	}
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("candidate became API principal", r.status)
	}
}
func TestDeviceIdentityPlaintextForwardedHeadersCannotSubstituteTLS(t *testing.T) {
	s, _, _ := deviceHTTPSFixture(t)
	r := httptest.NewRequest("GET", s.origin+"/api/device-identity/mode", nil)
	r.TLS = nil
	r.Header.Set("Forwarded", "proto=https")
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "tls_required") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestDeviceIdentityUnknownWireErrorIsNotOrdinaryConflict(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.deviceProblem(w, fmt.Errorf("outcome_unknown"))
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"code":"outcome_unknown"`) {
		t.Fatal("durable uncertainty hidden from closed UI", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.deviceProblem(w, fmt.Errorf("private synthetic detail must not leak"))
	if strings.Contains(w.Body.String(), "private synthetic") {
		t.Fatal("unknown native error exposed")
	}
}

func TestDeviceIdentityEarlyRejectionDoesNotDrainSlowBody(t *testing.T) {
	_, client, _ := deviceHTTPSFixture(t)
	transport := client.client.Transport.(*http.Transport)
	host := strings.TrimPrefix(client.origin, "https://")
	raw, e := transport.DialContext(context.Background(), "tcp", host)
	if e != nil {
		t.Fatal(e)
	}
	conn := tls.Client(raw, transport.TLSClientConfig.Clone())
	defer conn.Close()
	if e = conn.Handshake(); e != nil {
		t.Fatal(e)
	}
	if e = conn.SetDeadline(time.Now().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	// Native TLS + valid fixed Host/Origin, but route rejected before admission.
	// A missing body must not make net/http silently drain indefinitely.
	if _, e = fmt.Fprintf(conn, "POST /api/device-identity/unknown HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n", host, client.origin); e != nil {
		t.Fatal(e)
	}
	response, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	if e != nil {
		t.Fatal("early rejection waited for untrusted unread body", e)
	}
	defer response.Body.Close()
	if response.StatusCode != 404 || !response.Close {
		t.Fatal("early rejection did not close unread request", response.StatusCode, response.Close)
	}
}

func TestDeviceIdentityHTTPSLabelUsesExistingUnicodeContract(t *testing.T) {
	_, device, _ := deviceHTTPSFixture(t)
	device.call(t, "/api/device-identity/mode", nil)
	label := strings.Repeat("自有", 32) // 64 runes, existing Passkey label contract.
	r := device.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": label})
	if r.status != 200 {
		t.Fatal("valid existing Unicode label rejected", r.status, string(r.body))
	}
}
