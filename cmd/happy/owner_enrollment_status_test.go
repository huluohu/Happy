package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOwnerEnrollmentStatusReturnsOnlyRecognizedModes(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`{"kind":"setup"}`, "owner_enrollment_required\n"},
		{`{"kind":"first-run"}`, "owner_enrollment_required\n"},
		{`{"kind":"local-account"}`, "owner_enrolled_login_not_checked\n"},
		{`{"kind":"recovery"}`, "owner_recovery_required\n"},
		{`{"kind":"bootstrap-token"}`, ""},
		{`{"kind":"unknown"}`, ""},
		{`{"kind":"local-account","secret":"should-not-print"}`, ""},
		{strings.Repeat("x", 129), ""},
		{`{"kind":"local-account"}{}`, ""},
	} {
		var requests atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != "GET" || r.URL.Path != "/api/auth/mode" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Error("unexpected request")
			}
			http.SetCookie(w, &http.Cookie{Name: "intent", Value: "do-not-print"})
			fmt.Fprintln(w, tc.raw)
		}))
		var out bytes.Buffer
		err := runOwnerEnrollmentStatus([]string{"--listen", strings.TrimPrefix(s.URL, "http://")}, &out)
		s.Close()
		if requests.Load() != 1 || (err != nil) != (tc.want == "") || out.String() != tc.want {
			t.Fatalf("response %q: got %q, %v; %d requests", tc.raw, out.String(), err, requests.Load())
		}
	}
}

func TestOwnerEnrollmentStatusRefusesRedirectAndMixedFlags(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redirect.Close()
	for _, args := range [][]string{
		{"--listen", strings.TrimPrefix(redirect.URL, "http://")},
		{"--listen", "192.0.2.1:16666"},
		{"--listen", "127.0.0.1:16666", "--data", "outside"},
		{"--listen", "127.0.0.1:16666", "--listen", "127.0.0.1:16666"},
		{},
	} {
		var out bytes.Buffer
		if err := runOwnerEnrollmentStatus(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("did not refuse", args, err, out.String())
		}
	}
	if followed.Load() != 0 {
		t.Fatal("followed redirect")
	}
}

func TestOwnerEnrollmentStatusHTTPSExactLocalOrigin(t *testing.T) {
	// Own the trust material; don't use the operator's roots or credentials.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	writeTrust := func(raw []byte) string {
		p := filepath.Join(t.TempDir(), "management-ca.pem")
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := writeTrust(der)
	otherPub, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(2)
	other, err := x509.CreateCertificate(rand.Reader, template, template, otherPub, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongCA := writeTrust(other)
	var calls atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String())
		if r.Method != http.MethodGet || r.Host != "localhost:"+port || r.TLS == nil ||
			r.TLS.ServerName != "localhost" || r.URL.RequestURI() != "/api/auth/mode" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected local mode request")
		}
		http.SetCookie(w, &http.Cookie{Name: "intent", Value: "discard"})
		switch calls.Add(1) {
		case 1:
			fmt.Fprintln(w, `{"kind":"local-account"}`)
		case 2:
			http.Redirect(w, r, "/api/auth/mode", http.StatusFound)
		default:
			t.Error("unexpected follow-up request")
		}
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	defer s.Close()
	addr := s.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	origin := "https://localhost:" + port
	args := func(origin, path string) []string {
		return []string{"--listen", addr, "--management-origin", origin, "--management-ca", path}
	}
	var out bytes.Buffer
	if err := runOwnerEnrollmentStatus(args(origin, ca), &out); err != nil || out.String() != "owner_enrolled_login_not_checked\n" {
		t.Fatal("HTTPS status unavailable", err, out.String())
	}
	for _, invalid := range [][]string{
		args(origin, ca), // redirect
		args("https://example.com:"+port, ca),
		args(origin, wrongCA),
		args(origin, ""),
		args(origin, ca)[:4],
		args(origin+"/", ca),
		args("http://localhost:"+port, ca),
		args("https://localhost:1024", ca),
		{"--listen", addr, "--management-ca", ca},
		{"--listen", addr, "--management-origin", origin, "--listen", addr},
	} {
		out.Reset()
		if err := runOwnerEnrollmentStatus(invalid, &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted unexpected HTTPS input or response")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected request count", calls.Load())
	}
}
