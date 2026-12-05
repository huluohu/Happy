package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"github.com/fxamacker/cbor/v2"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/passkey"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func httpPKB64(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func httpPKClient(challenge, origin, kind string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}
func httpPKRegistration(t *testing.T, c, origin string, flags byte) ([]byte, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id := make([]byte, 32)
	rand.Read(id)
	pk, e := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	if e != nil {
		t.Fatal(e)
	}
	rp := sha256.Sum256([]byte("localhost"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags|0x40, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
	ad = append(ad, id...)
	ad = append(ad, pk...)
	obj, e := cbor.Marshal(map[string]any{"fmt": "none", "authData": ad, "attStmt": map[string]any{}})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": httpPKB64(id), "rawId": httpPKB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": httpPKB64(httpPKClient(c, origin, "webauthn.create")), "attestationObject": httpPKB64(obj), "transports": []string{"internal"}}, "clientExtensionResults": map[string]any{}})
	return raw, key, id
}
func httpPKAssertion(t *testing.T, key *ecdsa.PrivateKey, id []byte, c, origin string, count uint32, flags byte) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte("localhost"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, count)
	cd := httpPKClient(c, origin, "webauthn.get")
	h := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, e := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": httpPKB64(id), "rawId": httpPKB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": httpPKB64(cd), "authenticatorData": httpPKB64(ad), "signature": httpPKB64(sig)}, "clientExtensionResults": map[string]any{}})
	return raw
}

func TestPasskeyRealHTTPFormalAccountEnrollmentLoginReceipt(t *testing.T) {
	s := enrolledFixture(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s.host = "localhost:" + port
	s.origin = "http://" + s.host // Keep the test-selected listener authority and origin paired.
	origin := "http://" + s.host
	if e := s.gateway.ConfigurePasskeys(passkey.Config{Origin: origin, RPID: "localhost"}); e != nil {
		t.Fatal(e)
	}
	var cookie, intent *http.Cookie
	stamp := ""
	call := func(path string, v any, authenticated bool) (int, []byte, []*http.Cookie) {
		var body io.Reader
		if v != nil {
			raw, _ := json.Marshal(v)
			body = bytes.NewReader(raw)
		}
		method := "POST"
		if v == nil {
			method = "GET"
		}
		r, e := http.NewRequest(method, srv.URL+path, body)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = s.host
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if v != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if authenticated && cookie != nil {
			r.AddCookie(cookie)
			if stamp != "" {
				r.Header.Set("X-Happy-Session", stamp)
			}
		}
		if intent != nil {
			r.AddCookie(intent)
		}
		resp, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		return resp.StatusCode, raw, resp.Cookies()
	}
	code, raw, cookies := call("/api/passkey/mode", nil, false)
	if code != 200 || len(cookies) != 1 {
		t.Fatal(code, string(raw))
	}
	intent = cookies[0]
	code, raw, cookies = call("/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}, false)
	if code != 200 {
		t.Fatal(code, string(raw))
	}
	cookie = cookies[0]
	code, raw, _ = call("/api/account/me", nil, true)
	var me struct{ Session struct{ Stamp string } }
	if code != 200 || json.Unmarshal(raw, &me) != nil {
		t.Fatal(code, string(raw))
	}
	stamp = me.Session.Stamp
	code, raw, _ = call("/api/passkey/enroll-begin", map[string]string{"currentPassword": "synthetic enrolled server fixture", "label": "Owned test key"}, true)
	var begin passkey.Registration
	if code != 200 || json.Unmarshal(raw, &begin) != nil {
		t.Fatal(code, string(raw))
	}
	proof, key, id := httpPKRegistration(t, begin.Options.Response.Challenge.String(), origin, 5)
	code, raw, _ = call("/api/passkey/enroll-preview", map[string]any{"attemptId": begin.ID, "response": json.RawMessage(proof)}, true)
	var plan core.PasskeyPlan
	if code != 200 || json.Unmarshal(raw, &plan) != nil {
		t.Fatal(code, string(raw))
	}
	code, raw, _ = call("/api/passkey/execute", map[string]any{"planId": plan.ID, "key": "http-enroll-fixture", "confirm": true}, true)
	var job core.Job
	if code != 200 || json.Unmarshal(raw, &job) != nil || job.Status != "succeeded" {
		t.Fatal(code, string(raw))
	}
	code, raw, _ = call("/api/passkey/receipt", map[string]string{"jobId": job.ID}, true)
	if code != 200 || !strings.Contains(string(raw), `"status":"succeeded"`) {
		t.Fatal(code, string(raw))
	}
	code, raw, _ = call("/api/passkey/login-begin", map[string]string{"username": "fixture-owner"}, false)
	var assertion passkey.Assertion
	if code != 200 || json.Unmarshal(raw, &assertion) != nil {
		t.Fatal(code, string(raw))
	}
	signed := httpPKAssertion(t, key, id, assertion.Options.Response.Challenge.String(), origin, 1, 5)
	code, raw, cookies = call("/api/passkey/login-finish", map[string]any{"attemptId": assertion.ID, "response": json.RawMessage(signed)}, false)
	if code != 200 || len(cookies) != 1 || !cookies[0].HttpOnly || len(cookies[0].Value) != 64 {
		t.Fatal(code, string(raw))
	}
	cookie = cookies[0]
	stamp = ""
	code, raw, _ = call("/api/account/me", nil, true)
	if code != 200 || !strings.Contains(string(raw), `"kind":"local-account"`) {
		t.Fatal("real original session unavailable", code, string(raw))
	}
	code, raw, cookies = call("/api/passkey/login-finish", map[string]any{"attemptId": assertion.ID, "response": json.RawMessage(signed)}, false)
	if code == 200 || len(cookies) > 0 {
		t.Fatal("HTTP replay issued cookie", code, string(raw))
	}
}
func TestPasskeyHTTPGateCannotTrustForwardedOrAmbiguousIngress(t *testing.T) {
	s := enrolledFixture(t)
	s.host = "localhost:16666"
	s.origin = "http://" + s.host // Keep the test-selected listener authority and origin paired.
	if e := s.gateway.ConfigurePasskeys(passkey.Config{Origin: "https://localhost:16666", RPID: "localhost"}); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"plaintext-forwarded", "wrong-host", "duplicate-origin", "cross-site", "absolute-target", "query", "wrong-method"} {
		t.Run(kind, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://localhost:16666/api/passkey/login-begin", strings.NewReader(`{"username":"fixture-owner"}`))
			r.Header.Set("Origin", "https://localhost:16666")
			r.Header.Set("Content-Type", "application/json")
			if kind != "plaintext-forwarded" {
				r.TLS = &tls.ConnectionState{}
			}
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("Forwarded", "proto=https;host=localhost:16666")
			if kind == "wrong-host" {
				r.Host = "evil.test"
			}
			if kind == "duplicate-origin" {
				r.Header.Add("Origin", "https://localhost:16666")
			}
			if kind == "cross-site" {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			}
			if kind == "absolute-target" {
				r.URL.Host = "localhost:16666"
				r.URL.Scheme = "https"
			}
			if kind == "query" {
				r.URL.RawQuery = "rpId=evil.test"
			}
			if kind == "wrong-method" {
				r.Method = "PUT"
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code < 400 || len(w.Result().Cookies()) > 0 {
				t.Fatal("weak gate", kind, w.Code, w.Body.String())
			}
		})
	}
}

func TestPasskeyActualTLSModeUsesSecureIntentCookie(t *testing.T) {
	s := enrolledFixture(t)
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s.host = "localhost:" + port
	s.origin = "http://" + s.host // Keep the test-selected listener authority and origin paired.
	origin := "https://" + s.host
	if e := s.gateway.ConfigurePasskeys(passkey.Config{Origin: origin, RPID: "localhost"}); e != nil {
		t.Fatal(e)
	}
	r, e := http.NewRequest("GET", srv.URL+"/api/passkey/mode", nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Host = s.host
	r.Header.Set("Origin", origin)
	resp, e := srv.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	cookies := resp.Cookies()
	if resp.StatusCode != 200 || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("actual TLS did not scope login intent securely", resp.StatusCode)
	}
}
func TestPasskeyClosedOuterHTTPDecoder(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"username":null}`, `{"Username":"fixture-owner"}`, `{"username":"a","username":"b"}`, `{"username":"a","rpId":"evil.test"}`, `{"username":"a"} {}`, `{"username":"a","binaryPath":"/bin/sh"}`, `{"username":"a","currentPassword":"ignored"}`} {
		t.Run(raw, func(t *testing.T) {
			s := enrolledFixture(t)
			s.host = "localhost:16666"
			s.origin = "http://" + s.host // Keep the test-selected listener authority and origin paired.
			if e := s.gateway.ConfigurePasskeys(passkey.Config{Origin: "http://localhost:16666", RPID: "localhost"}); e != nil {
				t.Fatal(e)
			}
			r := httptest.NewRequest("POST", "http://localhost:16666/api/passkey/login-begin", strings.NewReader(raw))
			r.Header.Set("Origin", "http://localhost:16666")
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 400 || len(w.Result().Cookies()) > 0 {
				t.Fatal("not closed typed JSON", w.Code, w.Body.String())
			}
		})
	}
}
