package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/core"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDERCertificateHTTPExactInputApprovalAndExport(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(29), Subject: pkix.Name{CommonName: "Happy DER synthetic"}, DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	material := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sha := sha256.Sum256(material)
	inputSHA := sha256.Sum256(der)
	encoded := base64.StdEncoding.EncodeToString(der)
	marshal := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	before := request(s, "GET", "/api/state", "", cookie).Body.String()
	w := request(s, "POST", "/api/certificates/inspect", marshal(map[string]any{"der": encoded, "hostname": "example.test"}), cookie)
	var report core.CertificateReport
	json.Unmarshal(w.Body.Bytes(), &report)
	if w.Code != 200 || report.InputFormat != "der" || report.InputSHA256 != hex.EncodeToString(inputSHA[:]) || report.SHA256 != hex.EncodeToString(sha[:]) || report.HostnameStatus != "matched" || report.Trust != "not_checked" {
		t.Fatal(w.Code, w.Body.String())
	}
	if after := request(s, "GET", "/api/state", "", cookie).Body.String(); after != before {
		t.Fatal("inspect mutated state")
	}
	body := marshal(map[string]any{"name": "der-cert", "der": encoded, "enabled": true})
	w = request(s, "POST", "/api/certificates/preview", body, cookie)
	var plan core.Plan
	json.Unmarshal(w.Body.Bytes(), &plan)
	if w.Code != 200 || plan.After.CertificatePEM != string(material) || plan.After.CertificateSHA256 != hex.EncodeToString(sha[:]) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "POST", "/api/execute", marshal(map[string]any{"planId": plan.ID, "key": "der-http", "confirm": true}), cookie); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/certificates/export", marshal(map[string]any{"name": "der-cert", "version": 1, "sha256": hex.EncodeToString(sha[:])}), cookie)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), material) || w.Header().Get("Content-Type") != "application/x-pem-file" {
		t.Fatal(w.Code, w.Body.String())
	}
	scoped := core.Principal{Actor: "scoped", Session: "der-scoped", Role: "owner", Scoped: true, ServiceNames: map[string]bool{}}
	s.sessions[scoped.Session] = session{scoped, now.Add(time.Minute)}
	if w = request(s, "POST", "/api/certificates/preview", body, &http.Cookie{Name: core.ManagementCookieName, Value: scoped.Session}); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "POST", "/api/certificates/inspect", marshal(map[string]any{"der": encoded}), nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, v := range []map[string]any{{}, {"pem": "", "der": encoded}, {"pem": string(material), "der": encoded}, {"der": ""}, {"der": encoded + "\n"}, {"der": "!"}, {"der": strings.Repeat("A", 21849)}, {"der": base64.StdEncoding.EncodeToString(append(append([]byte{}, der...), 0))}, {"der": encoded, "path": "/etc/passwd"}, {"der": encoded, "url": "https://example.test"}} {
		for _, path := range []string{"inspect", "preview"} {
			input := map[string]any{}
			for k, v := range v {
				input[k] = v
			}
			if path == "preview" {
				input["name"] = "der-cert"
				input["enabled"] = true
			}
			w = request(s, "POST", "/api/certificates/"+path, marshal(input), cookie)
			if w.Code != 400 || strings.Contains(w.Body.String(), "/etc/passwd") || strings.Contains(w.Body.String(), encoded) {
				t.Fatal(path, w.Code, w.Body.String())
			}
		}
	}
}
