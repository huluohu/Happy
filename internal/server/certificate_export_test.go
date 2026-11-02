package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/core"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCertificateExportHTTPExactAttachmentAuthorizationAndExpiry(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(91), Subject: pkix.Name{CommonName: "Synthetic public export"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	material := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	b, _ := json.Marshal(map[string]any{"name": "export-test", "pem": material, "enabled": false})
	w := request(s, "POST", "/api/certificates/preview", string(b), cookie)
	var plan core.Plan
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	json.Unmarshal(w.Body.Bytes(), &plan)
	b, _ = json.Marshal(map[string]any{"planId": plan.ID, "key": "export-setup", "confirm": true})
	if w = request(s, "POST", "/api/execute", string(b), cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	b, _ = json.Marshal(map[string]any{"name": "export-test", "version": 1, "sha256": plan.After.CertificateSHA256})
	body := string(b)
	path := "/api/certificates/export"
	if w = request(s, "POST", path, body, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = request(s, "POST", path, body, cookie)
	if w.Code != 200 || w.Body.String() != material || w.Header().Get("Content-Type") != "application/x-pem-file" || w.Header().Get("X-Happy-SHA256") != plan.After.CertificateSHA256 || w.Header().Get("X-Happy-Config-Version") != "1" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Disposition"), "happy-public-export-test-v1-"+plan.After.CertificateSHA256[:12]+".pem") {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	for _, bad := range []string{`{"name":"export-test","sha256":"bad"}`, `{"name":"export-test","version":1,"sha256":"bad","path":"/etc/passwd"}`} {
		if w = request(s, "POST", path, bad, cookie); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	if w = request(s, "GET", path, "", cookie); w.Code != 405 {
		t.Fatal(w.Code)
	}
	b, _ = json.Marshal(map[string]any{"name": "export-test", "version": 0, "sha256": plan.After.CertificateSHA256})
	if w = request(s, "POST", path, string(b), cookie); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	sess := s.sessions[cookie.Value]
	sess.principal.Scoped = true
	sess.principal.ServiceNames = map[string]bool{}
	s.sessions[cookie.Value] = sess
	if w = request(s, "POST", path, body, cookie); w.Code != 403 || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatal(w.Code)
	}
	sess.expires = time.Now().Add(-time.Second)
	s.sessions[cookie.Value] = sess
	if w = request(s, "POST", path, body, cookie); w.Code != 401 || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatal(w.Code)
	}
}
