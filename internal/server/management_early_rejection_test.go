package server

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Independent of M18: this fixture needs only the native HTTPS management
// constructor. Trust the owned httptest certificate for its exact loopback IP;
// never disable certificate verification or use a public/external listener.
func managementEarlyTLSFixture(t *testing.T) (*Server, string, *tls.Config) {
	t.Helper()
	old := setup(t)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	origin := "https://" + listener.Addr().String()
	s, e := NewWithOrigin(old.gateway, "synthetic-native-https-token", origin, nil)
	if e != nil {
		listener.Close()
		t.Fatal(e)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.Listener.Close()
	ts.Listener = listener
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	return s, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}
func TestManagementHTTPSEarlyGatesRejectIncompleteBodyWithoutDraining(t *testing.T) {
	s, addr, config := managementEarlyTLSFixture(t)
	plaintext := httptest.NewServer(s)
	t.Cleanup(plaintext.Close)
	plainAddr := plaintext.Listener.Addr().String()
	for _, tt := range []struct {
		name, host, origin, code string
		plain                    bool
	}{
		{name: "wrongHost", host: "wrong.invalid:16666", origin: s.origin, code: "host_denied"},
		{name: "wrongOrigin", host: s.host, origin: "https://wrong.invalid:16666", code: "origin_denied"},
		{name: "noTLSWithSpoofedForwarded", host: s.host, origin: s.origin, code: "tls_required", plain: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var conn net.Conn
			var e error
			if tt.plain {
				conn, e = net.Dial("tcp4", plainAddr)
			} else {
				conn, e = tls.Dial("tcp4", addr, config.Clone())
			}
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			if e = conn.SetDeadline(time.Now().Add(time.Second)); e != nil {
				t.Fatal(e)
			}
			// Intentionally never transmit the promised small body. Unlike a giant
			// body, this is below net/http's automatic close threshold and exposes drain.
			_, e = fmt.Fprintf(conn, "POST /api/login HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\nForwarded: proto=https;host=%s\r\nX-Forwarded-Proto: https\r\n\r\n", tt.host, tt.origin, s.host)
			if e != nil {
				t.Fatal(e)
			}
			response, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
			if e != nil {
				t.Fatal("native early gate drained missing untrusted body", e)
			}
			defer response.Body.Close()
			body, e := io.ReadAll(io.LimitReader(response.Body, 4096))
			if e != nil {
				t.Fatal(e)
			}
			if response.StatusCode != 403 || !response.Close || !strings.Contains(string(body), tt.code) {
				t.Fatal(response.StatusCode, response.Close, string(body))
			}
		})
	}
}
func TestManagementHTTPSCorrectNativeRequestsPreserveKeepAlive(t *testing.T) {
	s, addr, config := managementEarlyTLSFixture(t)
	conn, e := tls.Dial("tcp4", addr, config)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if e = conn.SetDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		if _, e = fmt.Fprintf(conn, "GET /api/auth/mode HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\n\r\n", s.host, s.origin); e != nil {
			t.Fatal(e)
		}
		response, e := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if e != nil {
			t.Fatal("legitimate same TLS connection was closed", i, e)
		}
		_, e = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		if response.StatusCode != 200 || response.Close {
			t.Fatal("native successful keepalive changed", i, response.StatusCode, response.Close)
		}
	}
}
