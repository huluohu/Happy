package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFrontendTLSActualSharedListenerAndWSS(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	provider, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	defer provider.close()
	b := frontendTLSMaterialBinding{Owner: "synthetic-owner", Certificate: "test-cert", Revision: 1}
	m, e := provider.stage(b, cert, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = provider.activate(m.ID, b, time.Now()); e != nil {
		t.Fatal(e)
	}
	lease, e := provider.acquire(m.ID, b, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	defer lease.close()
	h, e := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 16), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{lease.certificate}})
	if e != nil {
		t.Fatal(e)
	}
	upstream := websocketFixture(t)
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(h.listener.Addr().String())
	authority := net.JoinHostPort("business.test", port)
	s := Spec{Kind: "http", Name: "alpha", Listen: h.listener.Addr().String(), Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true, HTTPHost: authority, HTTPForwardHeaders: "socket-v1", WebSocket: true, WebSocketMaxSeconds: 10}
	f := &forward{shared: h, spec: s, target: s.Target, kind: "http", tunnels: map[*websocketTunnel]bool{}, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	f.server, e = f.httpServer()
	if e != nil {
		h.listener.Close()
		t.Fatal(e)
	}
	h.refs[f] = true
	defer f.close()
	h.publish([]httpRoute{{spec: s, forward: f}})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("root parse")
	}
	for _, configuration := range []*tls.Config{{RootCAs: x509.NewCertPool(), ServerName: "business.test", MinVersion: tls.VersionTLS12}, {RootCAs: roots, ServerName: "wrong.test", MinVersion: tls.VersionTLS12}} {
		bad, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, configuration)
		if e == nil {
			bad.Close()
			t.Fatal("invalid trust/hostname accepted")
		}
	}
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal("actual TLS", e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	request := "GET /socket HTTP/1.1\r\nHost: " + authority + "\r\nOrigin: https://" + authority + "\r\nX-Forwarded-Proto: http\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + wsKey + "\r\n\r\n"
	if _, e = io.WriteString(c, request); e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(c)
	response, e := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 101 {
		t.Fatal("WSS origin rejected", response.Status)
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	header := make([]byte, 2)
	if _, e = io.ReadFull(reader, header); e != nil {
		t.Fatal(e)
	}
	data := make([]byte, int(header[1]&127))
	if _, e = io.ReadFull(reader, data); e != nil || string(data) != "echo:hi" {
		t.Fatal(string(data), e)
	}
}
