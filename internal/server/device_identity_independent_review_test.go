package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Reuse the existing owned CA/dialer with a new empty cookie jar. No credential
// or cookie is copied between clients; all principals use original HTTP login.
func deviceReviewFreshClient(t *testing.T, original *deviceHTTPSClient) *deviceHTTPSClient {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	return &deviceHTTPSClient{origin: original.origin, client: &http.Client{
		Transport: original.client.Transport, Jar: jar, Timeout: 10 * time.Second,
	}}
}
func deviceReviewPasswordLogin(t *testing.T, c *deviceHTTPSClient, username string) {
	t.Helper()
	if r := c.call(t, "/api/auth/mode", nil); r.status != 200 {
		t.Fatal(r.status)
	}
	if r := c.call(t, "/api/login", map[string]string{"username": username, "password": "synthetic enrolled server fixture"}); r.status != 200 {
		t.Fatal("formal review login", r.status, string(r.body))
	}
	c.refresh(t)
}
func deviceReviewReady(t *testing.T, c *deviceHTTPSClient) (core.DeviceRegistration, core.DeviceRequestStatus, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	if r := c.call(t, "/api/device-identity/mode", nil); r.status != 200 {
		t.Fatal(r.status)
	}
	r := c.call(t, "/api/device-identity/request/begin", map[string]string{"username": "fixture-owner", "label": "Private review candidate"})
	var begin core.DeviceRegistration
	if r.status != 200 || json.Unmarshal(r.body, &begin) != nil {
		t.Fatal(r.status, string(r.body))
	}
	raw, key, id := httpPKRegistration(t, begin.Registration.Options.Response.Challenge.String(), c.origin, 5)
	r = c.call(t, "/api/device-identity/request/register", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)})
	var proving core.DeviceProofChallenge
	if r.status != 200 || json.Unmarshal(r.body, &proving) != nil {
		t.Fatal(r.status, string(r.body))
	}
	raw = httpPKAssertion(t, key, id, proving.Assertion.Options.Response.Challenge.String(), c.origin, 1, 5)
	r = c.call(t, "/api/device-identity/request/prove", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)})
	var ready core.DeviceRequestStatus
	if r.status != 200 || json.Unmarshal(r.body, &ready) != nil || ready.State != "ready" {
		t.Fatal(r.status, string(r.body))
	}
	return begin, ready, key, id
}
func TestDeviceIdentityIndependentHTTPSCrossAccountSessionAndSecretBoundaries(t *testing.T) {
	_, owner, candidate := deviceHTTPSFixtureAccountsReview(t, nil,
		identity.Account{Username: "review-other-owner", DisplayName: "Other owned fixture", Role: "owner"},
		identity.Account{Username: "review-scoped-owner", DisplayName: "Scoped owned fixture", Role: "owner", Scoped: true, ServiceNames: []string{"review-service"}},
	)
	begin, ready, key, id := deviceReviewReady(t, candidate)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	foreign := deviceReviewFreshClient(t, owner)
	deviceReviewPasswordLogin(t, foreign, "review-other-owner")
	scoped := deviceReviewFreshClient(t, owner)
	deviceReviewPasswordLogin(t, scoped, "review-scoped-owner")
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	for _, c := range []*deviceHTTPSClient{foreign, scoped} {
		if r := c.call(t, "/api/device-identity/approve/preview", map[string]string{"code": ready.Code, "expiresAt": expiry}); r.status == 200 {
			t.Fatal("foreign/scoped owner claimed candidate")
		}
		if r := c.call(t, "/api/device-identity/request/status", map[string]string{"requestId": begin.RequestID}); r.status != 401 {
			t.Fatal("management owner bypassed exact candidate-browser lease", r.status)
		}
	}
	// Knowing current management stamps without its independently tracked cookie
	// does not elevate the candidate before approval.
	candidate.stamp, candidate.owner = owner.stamp, owner.owner
	if r := candidate.call(t, "/api/device-identity/devices", map[string]uint64{"offset": 0, "version": 0}); r.status != 401 {
		t.Fatal("stamps granted a principal", r.status)
	}
	candidate.stamp, candidate.owner = "", ""
	r := owner.call(t, "/api/device-identity/approve/preview", map[string]string{"code": ready.Code, "expiresAt": expiry})
	var review core.DeviceAuthorizationReview
	if r.status != 200 || json.Unmarshal(r.body, &review) != nil {
		t.Fatal(r.status, string(r.body))
	}
	// Another newly authenticated session of the SAME account has current stamps
	// but cannot execute the original session's unconsumed approval.
	replacement := deviceReviewFreshClient(t, owner)
	deviceReviewPasswordLogin(t, replacement, "fixture-owner")
	command := map[string]any{"planId": review.ID, "key": "k-" + strings.Repeat("8", 32), "confirm": true}
	if r := replacement.call(t, "/api/device-identity/execute", command); r.status != 409 {
		t.Fatal("replacement session consumed old approval", r.status, string(r.body))
	}
	r = owner.call(t, "/api/device-identity/execute", command)
	var job core.Job
	if r.status != 200 || json.Unmarshal(r.body, &job) != nil || job.Status != "succeeded" {
		t.Fatal("foreign attempt damaged original approval", r.status, string(r.body))
	}
	if r := replacement.call(t, "/api/device-identity/receipt", map[string]string{"planId": review.ID}); r.status != 200 {
		t.Fatal("fresh same-account read-only receipt refused", r.status)
	}
	if r := foreign.call(t, "/api/device-identity/receipt", map[string]string{"planId": review.ID}); r.status != 401 {
		t.Fatal("foreign account got private receipt", r.status)
	}
	page := foreign.call(t, "/api/device-identity/devices", map[string]uint64{"offset": 0, "version": 0})
	var devices core.DeviceAuthorizationsPage
	if page.status != 200 || json.Unmarshal(page.body, &devices) != nil || devices.Total != 0 || len(devices.Devices) != 0 {
		t.Fatal("foreign device metadata leak", page.status, string(page.body))
	}
	state := foreign.call(t, "/api/state", nil)
	if state.status != 200 {
		t.Fatal(state.status)
	}
	for _, secret := range []string{review.DeviceID, review.Label, review.KeyDigest, job.ID, base64.RawURLEncoding.EncodeToString(id), owner.cookie(t), candidate.cookie(t)} {
		if secret != "" && strings.Contains(string(state.body), secret) {
			t.Fatal("foreign public projection disclosed private device metadata")
		}
	}
	// Approval is not authentication. Only a fresh candidate-key assertion may
	// obtain its own independent existing-registry cookie.
	if candidate.cookie(t) != "" {
		t.Fatal("approval transferred management cookie")
	}
	deviceHTTPSPasskeyLogin(t, candidate, key, id, 2)
	if candidate.cookie(t) == "" || candidate.cookie(t) == owner.cookie(t) || candidate.cookie(t) == replacement.cookie(t) {
		t.Fatal("session credential copied instead of issued independently")
	}
	r = owner.call(t, "/api/device-identity/revoke/preview", map[string]string{"deviceId": review.DeviceID})
	var revoke core.DeviceAuthorizationReview
	if r.status != 200 || json.Unmarshal(r.body, &revoke) != nil {
		t.Fatal(r.status, string(r.body))
	}
	r = owner.call(t, "/api/device-identity/execute", map[string]any{"planId": revoke.ID, "key": "k-" + strings.Repeat("9", 32), "confirm": true})
	if r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if r := candidate.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("revoked candidate still authenticated", r.status)
	}
	if r := owner.call(t, "/api/state", nil); r.status != 200 {
		t.Fatal("revocation retired unrelated primary/password owner", r.status)
	}
}

func TestDeviceIdentityIndependentHTTPSSlowBodyCannotUseLoggedOutSession(t *testing.T) {
	s, owner, _ := deviceHTTPSFixture(t)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	transport := owner.client.Transport.(*http.Transport)
	host := strings.TrimPrefix(owner.origin, "https://")
	raw, e := transport.DialContext(context.Background(), "tcp", host)
	if e != nil {
		t.Fatal(e)
	}
	conn := tls.Client(raw, transport.TLSClientConfig.Clone())
	defer conn.Close()
	if e = conn.Handshake(); e != nil {
		t.Fatal(e)
	}
	if e = conn.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
		t.Fatal(e)
	}
	body := `{"offset":0,"version":0}`
	u, _ := http.NewRequest("POST", owner.origin+"/api/device-identity/devices", nil)
	for _, cookie := range owner.client.Jar.Cookies(u.URL) {
		u.AddCookie(cookie)
	}
	if _, e = fmt.Fprintf(conn, "POST /api/device-identity/devices HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\nX-Happy-Session: %s\r\nX-Happy-Owner: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", host, owner.origin, u.Header.Get("Cookie"), owner.stamp, owner.owner, len(body), body[:10]); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for len(s.deviceControls) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(s.deviceControls) == 0 {
		t.Fatal("slow owner control never entered bounded admission")
	}
	if r := owner.call(t, "/api/logout", struct{}{}); r.status != 200 {
		t.Fatal(r.status)
	}
	if _, e = io.WriteString(conn, body[10:]); e != nil {
		t.Fatal(e)
	}
	response, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal("slow control used a logged-out original session", response.StatusCode)
	}
}
