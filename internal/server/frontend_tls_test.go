package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/core"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFrontendTLSHTTPStrictOwnerStageApprovalReceipt(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	principal, e := s.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "synthetic-seed-session")
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(73), Subject: pkix.Name{CommonName: "business.test"}, DNSNames: []string{"business.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(privatePEM)
	defer clear(private)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	cp, e := s.gateway.PreviewPublicCertificate(principal, "server-cert", cert, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.gateway.Execute(principal, cp.ID, "seed-cert"); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("synthetic")) }))
	defer up.Close()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	spec := core.Spec{Name: "alpha", Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), HTTPHost: net.JoinHostPort("business.test", port), Enabled: true}
	plan, e := s.gateway.Preview(principal, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.gateway.Execute(principal, plan.ID, "seed-rule"); e != nil {
		t.Fatal(e)
	}
	state, _ := s.gateway.Snapshot(principal)
	payload, _ := json.Marshal(map[string]any{"certificate": "server-cert", "version": state.Version, "keyPEM": string(privatePEM)})
	if w := request(s, "POST", "/api/http/tls/material", string(payload), nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(s, "POST", "/api/http/tls/material", `{"certificate":"server-cert","version":2,"keyPEM":"","extra":true}`, cookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	for _, ambiguous := range []string{strings.Replace(string(payload), `"certificate":`, `"Certificate":`, 1), strings.Replace(string(payload), `{`, `{"certificate":"absent",`, 1)} {
		if w := request(s, "POST", "/api/http/tls/material", ambiguous, cookie); w.Code != 400 {
			t.Fatal("ambiguous material input accepted", w.Code)
		}
	}
	w := request(s, "POST", "/api/http/tls/material", string(payload), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var material struct{ ID string }
	json.Unmarshal(w.Body.Bytes(), &material)
	draft, _ := json.Marshal(map[string]any{"listen": address, "certificate": "server-cert", "materialId": material.ID, "enabled": true, "version": state.Version})
	w = request(s, "POST", "/api/http/tls/preview", string(draft), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var approval core.FrontendTLSPlan
	json.Unmarshal(w.Body.Bytes(), &approval)
	command, _ := json.Marshal(map[string]any{"planId": approval.ID, "key": "http-tls-once", "confirm": false})
	if w = request(s, "POST", "/api/http/tls/execute", string(command), cookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	command, _ = json.Marshal(map[string]any{"planId": approval.ID, "key": "http-tls-once", "confirm": true})
	w = request(s, "POST", "/api/http/tls/execute", string(command), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var job core.Job
	json.Unmarshal(w.Body.Bytes(), &job)
	if job.Status != "succeeded" || job.Operation != "http.frontend_tls" {
		t.Fatal(job.Status, job.Operation)
	}
	receipt, _ := json.Marshal(map[string]any{"jobId": job.ID})
	for _, result := range []*httptest.ResponseRecorder{w, request(s, "POST", "/api/http/tls/receipt", string(receipt), cookie), request(s, "GET", "/api/http/tls", "", cookie), request(s, "GET", "/api/state", "", cookie)} {
		if result.Code != 200 || strings.Contains(result.Body.String(), "PRIVATE KEY") || strings.Contains(result.Body.String(), string(privatePEM)) {
			t.Fatal("response failed or exposed material", result.Code)
		}
	}
}
