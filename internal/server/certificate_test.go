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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCertificateInspectionHTTPRealParserNoMutation(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "Synthetic Happy inspection"}, DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
	if e != nil {
		t.Fatal(e)
	}
	data := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	body, _ := json.Marshal(map[string]string{"pem": data, "hostname": "example.test"})
	const path = "/api/certificates/inspect"
	before := request(s, "GET", "/api/state", "", cookie).Body.String()
	if w := request(s, "POST", path, string(body), nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, p := range []core.Principal{{Actor: "owner", Session: "test-owner", Role: "owner"}, {Actor: "viewer", Session: "test-viewer", Role: "viewer", Scoped: true, ServiceNames: map[string]bool{}}} {
		s.sessions[p.Session] = session{p, time.Now().Add(time.Minute)}
		w := request(s, "POST", path, string(body), &http.Cookie{Name: core.ManagementCookieName, Value: p.Session})
		var report core.CertificateReport
		if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil {
			t.Fatal(e, w.Body.String())
		}
		if w.Code != 200 || report.HostnameStatus != "matched" || report.ChainStatus != "self_signed" || report.Trust != "not_checked" || len(report.Certificates) != 1 || report.Certificates[0].Serial != "42" || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
			t.Fatal(w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cached certificate metadata")
		}
	}
	if after := request(s, "GET", "/api/state", "", cookie).Body.String(); after != before {
		t.Fatal("inspection changed state")
	}
	for _, bad := range []string{`{"pem":"-----BEGIN PRIVATE KEY-----\\nPRIVATE-SENTINEL"}`, `{"pem":"bad","hostname":"https://example.test"}`, `{"pem":"bad","path":"/etc/passwd"}`, `{"pem":"bad","url":"https://example.test"}`, `{} {}`, `{"pem":"` + strings.Repeat("x", (512<<10)+1) + `"}`} {
		w := request(s, "POST", path, bad, cookie)
		if w.Code != 400 || strings.Contains(w.Body.String(), "PRIVATE-SENTINEL") || strings.Contains(w.Body.String(), "/etc/passwd") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", path, "", cookie); w.Code != 405 {
		t.Fatal(w.Code)
	}
	for _, origin := range []string{"", "http://evil.invalid"} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666"+path, strings.NewReader(string(body)))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	s.certificateBudget <- struct{}{}
	if w := request(s, "POST", path, string(body), cookie); w.Code != 429 {
		t.Fatal(w.Code)
	}
	<-s.certificateBudget
}

func TestCertificateInventoryHTTPApprovalReadRestoreAndScope(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(19), Subject: pkix.Name{CommonName: "Synthetic inventory"}, DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	material := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	body, _ := json.Marshal(map[string]any{"name": "cert", "pem": material, "enabled": true})
	w := request(s, "POST", "/api/certificates/preview", string(body), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	json.Unmarshal(w.Body.Bytes(), &plan)
	if w = request(s, "POST", "/api/certificates/read", `{"name":"cert"}`, cookie); w.Code != 400 {
		t.Fatal("unapproved", w.Code)
	}
	apply := func(p core.Plan, k string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"planId": p.ID, "key": k, "confirm": true})
		w := request(s, "POST", "/api/execute", string(b), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	apply(plan, "create")
	w = request(s, "POST", "/api/certificates/read", `{"name":"cert","hostname":"example.test"}`, cookie)
	var report core.CertificateInventoryReport
	json.Unmarshal(w.Body.Bytes(), &report)
	if w.Code != 200 || report.Version != 1 || report.Report.HostnameStatus != "matched" || report.Report.Trust != "not_checked" {
		t.Fatal(w.Code, w.Body.String())
	}
	body, _ = json.Marshal(map[string]any{"name": "cert", "pem": material, "enabled": false})
	w = request(s, "POST", "/api/certificates/preview", string(body), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	json.Unmarshal(w.Body.Bytes(), &plan)
	apply(plan, "disable")
	w = request(s, "POST", "/api/certificates/restore-preview", `{"name":"cert","version":1}`, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	json.Unmarshal(w.Body.Bytes(), &plan)
	if plan.Operation != "certificate.restore" {
		t.Fatal(plan)
	}
	apply(plan, "restore")
	id := "cert-scoped"
	s.sessions[id] = session{core.Principal{Actor: "scoped", Session: id, Role: "owner", Scoped: true, ServiceNames: map[string]bool{}}, now.Add(time.Minute)}
	scoped := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	for _, path := range []string{"read", "restore-preview", "preview"} {
		payload := `{"name":"cert","version":1}`
		if path == "read" {
			payload = `{"name":"cert"}`
		}
		if path == "preview" {
			payload = string(body)
		}
		w = request(s, "POST", "/api/certificates/"+path, payload, scoped)
		if w.Code != 403 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	for path, input := range map[string]string{"preview": `{"name":"cert","pem":"bad"}`, "restore-preview": `{"name":"cert"}`, "read": `{"name":"cert","path":"/etc/passwd"}`} {
		if w = request(s, "POST", "/api/certificates/"+path, input, cookie); w.Code != 400 {
			t.Fatal(path, w.Code)
		}
	}
}

func TestCertificateInspectionReports64DayRenewalWindow(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	const day = 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	// A leaf issued 43 days ago is inside the final third of a 64-day lifetime,
	// but would still be outside a schedule based on two thirds of 90 days.
	issued := now.Add(-43 * day)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic root"}, NotBefore: now.Add(-180 * day), NotAfter: now.Add(180 * day), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leafPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "renew.example.test"}, DNSNames: []string{"renew.example.test"}, NotBefore: issued, NotAfter: issued.Add(64 * day), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, priv)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})...)
	body, err := json.Marshal(map[string]string{"pem": string(chain), "hostname": "renew.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	before := request(s, "GET", "/api/state", "", cookie).Body.String()
	const path = "/api/certificates/inspect"
	if got := request(s, "POST", path, string(body), nil); got.Code != 401 {
		t.Fatalf("unauthenticated: %d", got.Code)
	}
	w := request(s, "POST", path, string(body), cookie)
	var report core.CertificateReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil || w.Code != 200 {
		t.Fatalf("%d %v: %s", w.Code, err, w.Body)
	}
	expected := issued.Add(42*day + 16*time.Hour)
	if v := report.RenewalWindow; v == nil || !v.StartsAt.Equal(expected) || v.Status != "due" || report.Trust != "not_checked" || report.Deployment != "not_configured" {
		t.Fatalf("want read-only due window %v, got %s", expected, w.Body)
	}
	if after := request(s, "GET", "/api/state", "", cookie).Body.String(); after != before {
		t.Fatal("inspection changed state")
	}
}
