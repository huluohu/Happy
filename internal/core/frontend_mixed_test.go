package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func mixedWire(t *testing.T, address, host string) int {
	t.Helper()
	c, e := net.DialTimeout("tcp", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	_, port, _ := net.SplitHostPort(address)
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s:%s\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n", host, port)
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	return r.StatusCode
}
func mixedCommit(t *testing.T, g *Gateway, p Principal, d FrontendTLSDraft, key string) Job {
	t.Helper()
	state, _ := g.Snapshot(p)
	d.Version = state.Version
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteFrontendTLS(p, plan.ID, key)
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return j
}
func TestFrontendMixedExplicitHostsAndSameSocket(t *testing.T) {
	g, p, a, certs, _, d := frontendSNISetup(t)
	d.HTTPHosts = []string{"business.test"}
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.TLS.HTTPHosts) != 1 || len(plan.TLS.PreviousHTTPHosts) != 0 {
		t.Fatal("incomplete transport review", plan.TLS)
	}
	plan.TLS.HTTPHosts[0] = "second.test" // Public evidence must not mutate sealed authority.
	j, e := g.ExecuteFrontendTLS(p, plan.ID, "mixed-explicit")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if mixedWire(t, a.Listen, "business.test") != 200 || mixedWire(t, a.Listen, "second.test") != 426 {
		t.Fatal("plaintext domain authority lost")
	}
	for i, host := range []string{"business.test", "second.test"} {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(certs[i])
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
	}
	state, _ := g.Snapshot(p)
	d.Version = state.Version
	legacy := d
	legacy.HTTPHosts = nil
	if _, e = g.PreviewFrontendTLS(p, legacy); e == nil {
		t.Fatal("legacy omission silently edits mixed transport")
	}
	for _, hosts := range [][]string{{"second.test", "second.test"}, {"unknown.test"}, {"Business.test", "business.test."}, {"localhost"}, {"*"}} {
		bad := d
		bad.HTTPHosts = hosts
		if _, e = g.PreviewFrontendTLS(p, bad); e == nil {
			t.Fatal("invalid plaintext list", hosts)
		}
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 6 {
		t.Fatal("mixed schema", disk.Schema, e)
	}
	raw, _ := os.ReadFile(g.path)
	if inspectRecoveryState(raw).Format == "invalid" {
		t.Fatal("mixed recovery inspection")
	}
	d.HTTPHosts = []string{}
	mixedCommit(t, g, p, d, "mixed-revoke")
	if mixedWire(t, a.Listen, "business.test") != 426 {
		t.Fatal("plaintext survived revocation")
	}
	state, _ = g.Snapshot(p)
	if state.Schema != 6 {
		t.Fatal("schema downgraded")
	}
}

func TestFrontendMixedClassifierParallelFragmentsAndClose(t *testing.T) {
	base, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	budget := make(chan struct{}, 4)
	capped := &cappedListener{Listener: base, local: make(chan struct{}, 4), global: budget}
	listener := newFrontendProtocolListener(capped, &tls.Config{MinVersion: tls.VersionTLS12})
	defer listener.Close()
	slow, e := net.Dial("tcp", base.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer slow.Close()
	received := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			received <- c
		}
	}()
	fast, e := net.Dial("tcp", base.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer fast.Close()
	fast.Write([]byte("G"))
	fast.Write([]byte("ET / HTTP/1.1\r\nHost: business.test\r\n\r\n"))
	select {
	case c := <-received:
		c.SetReadDeadline(time.Now().Add(time.Second))
		p := make([]byte, 3)
		if _, e := io.ReadFull(c, p); e != nil || string(p) != "GET" {
			t.Fatal(string(p), e)
		}
		c.Close()
	case <-time.After(time.Second):
		t.Fatal("no-byte peer blocked acceptance")
	}
	listener.Close()
	if len(budget) != 0 {
		t.Fatal("pending classification leaked admission", len(budget))
	}
	slow.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = slow.Read(make([]byte, 1)); e == nil {
		t.Fatal("close left pending peer")
	}
}

func TestFrontendMixedMalformedTimeoutAndTLSFailureNeverFallBack(t *testing.T) {
	g, p, a, _, _, d := frontendSNISetup(t)
	d.HTTPHosts = []string{"business.test"}
	mixedCommit(t, g, p, d, "mixed-wire")
	for _, prefix := range [][]byte{[]byte("get / HTTP/1.1\r\n\r\n"), {0x15, 3, 3, 0, 1, 0}, append([]byte{0x16}, []byte("GET / HTTP/1.1\r\nHost: "+a.HTTPHost+"\r\n\r\n")...)} {
		c, e := net.DialTimeout("tcp", a.Listen, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write(prefix)
		raw, _ := io.ReadAll(c)
		c.Close()
		if len(raw) > 0 && string(raw[:min(4, len(raw))]) == "HTTP" {
			t.Fatal("malformed/TLS failure became plaintext response", string(raw))
		}
	}
	c, e := net.DialTimeout("tcp", a.Listen, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(7 * time.Second))
	start := time.Now()
	_, e = c.Read(make([]byte, 1))
	if e == nil || time.Since(start) > 6500*time.Millisecond {
		t.Fatal("classification deadline not enforced", e, time.Since(start))
	}
	if mixedWire(t, a.Listen, "business.test") != 200 {
		t.Fatal("timeout damaged listener")
	}
}

func TestFrontendMixedUnknownClosesBothProtocols(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				g, p, a, _, _, d := frontendSNISetup(t)
				d.HTTPHosts = []string{"business.test"}
				mixedCommit(t, g, p, d, "mixed-good")
				state, _ := g.Snapshot(p)
				d.Version = state.Version
				d.HTTPHosts = []string{}
				plan, e := g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.ExecuteFrontendTLS(p, plan.ID, "mixed-unknown")
				code(t, e, "outcome_unknown")
				if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("uncertain transport permission kept listener")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("restart replayed mixed permission")
				}
			})
		}
	}
}

func TestFrontendMixedKeepaliveRevocationAndSchemaPreservation(t *testing.T) {
	g, p, a, certs, _, d := frontendSNISetup(t)
	d.HTTPHosts = []string{"business.test"}
	mixedCommit(t, g, p, d, "mixed-keepalive")
	c, e := net.DialTimeout("tcp", a.Listen, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	reader := bufio.NewReader(c)
	request := func() int {
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", a.HTTPHost)
		r, e := http.ReadResponse(reader, nil)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return r.StatusCode
	}
	if request() != 200 {
		t.Fatal("initial plaintext denied")
	}
	d.HTTPHosts = []string{}
	mixedCommit(t, g, p, d, "mixed-revoke-keepalive")
	mixedClosed(t, c, reader)
	if mixedWire(t, a.Listen, "business.test") != 426 {
		t.Fatal("fresh request retained revoked permission")
	}
	frontendPeer(t, a.Listen, certs[0])
	spec := a
	spec.Enabled = false
	plan, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "ordinary-after-mixed"); e != nil {
		t.Fatal(e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 6 || len(disk.TLSListeners) != 2 {
		t.Fatal("generic write downgraded schema6", e)
	}
	change, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Synthetic Mixed Owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, change.ID, "profile-mixed-schema"); e != nil {
		t.Fatal(e)
	}
	disk, e = load(g.path)
	if e != nil || disk.Schema != 6 {
		t.Fatal("account write downgraded schema6", e)
	}
	bad := clone(disk)
	bad.TLSListeners[0].HTTPHosts = []string{"business.test"}
	if validFrontendTLSPolicies(bad) {
		t.Fatal("inconsistent mixed group accepted")
	}
}

type mixedTemporaryError struct{}

func (mixedTemporaryError) Error() string   { return "owned transient accept" }
func (mixedTemporaryError) Timeout() bool   { return false }
func (mixedTemporaryError) Temporary() bool { return true }

type mixedTemporaryListener struct {
	net.Listener
	once bool
}

func (l *mixedTemporaryListener) Accept() (net.Conn, error) {
	if !l.once {
		l.once = true
		return nil, mixedTemporaryError{}
	}
	return l.Listener.Accept()
}
func TestFrontendMixedTemporaryAcceptRecovers(t *testing.T) {
	base, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener := newFrontendProtocolListener(&mixedTemporaryListener{Listener: base}, &tls.Config{MinVersion: tls.VersionTLS12})
	defer listener.Close()
	c, e := net.DialTimeout("tcp", base.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	result := make(chan error, 1)
	go func() {
		accepted, e := listener.Accept()
		if accepted != nil {
			accepted.Close()
		}
		result <- e
	}()
	select {
	case e := <-result:
		if e != nil {
			t.Fatal("temporary failure stranded classifier", e)
		}
	case <-time.After(time.Second):
		t.Fatal("accept did not recover")
	}
}
func mixedSocket(t *testing.T, listen, authority string, public []byte, secure bool) (net.Conn, *bufio.Reader) {
	t.Helper()
	var c net.Conn
	var e error
	scheme := "http://"
	if secure {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(public)
		c, e = tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listen, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
		scheme = "https://"
	} else {
		c, e = net.DialTimeout("tcp", listen, time.Second)
	}
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: %s\r\nOrigin: %s%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", authority, scheme, authority, wsKey)
	reader := bufio.NewReader(c)
	r, e := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if e != nil || r.StatusCode != 101 {
		c.Close()
		t.Fatal("owned socket setup", r, e)
	}
	c.SetDeadline(time.Time{})
	return c, reader
}
func mixedWebGateway(t *testing.T, short bool) (*Gateway, Principal, Spec, FrontendTLSDraft, []byte) {
	t.Helper()
	// Reserve the upstream first so its ephemeral port cannot be assigned
	// to the frontend, even after the frontend is temporarily stopped.
	up := websocketFixture(t)
	g, p, a, certs, keys, d := frontendSNISetup(t)
	a.Enabled = false
	plan, e := g.Preview(p, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "ws-stop"); e != nil {
		t.Fatal(e)
	}
	a.Target = strings.TrimPrefix(up.URL, "http://")
	a.Enabled = true
	a.WebSocket = true
	a.WebSocketMaxSeconds = 20
	plan, e = g.Preview(p, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "ws-config"); e != nil {
		t.Fatal(e)
	}
	if short {
		certs[0], keys[0] = frontendNamedMaterialLifetime(t, "business.test", 4*time.Second)
		plan, e = g.PreviewPublicCertificate(p, "short-mixed-cert", string(certs[0]), true)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, plan.ID, "short-mixed-public"); e != nil {
			t.Fatal(e)
		}
		d.Certificates[0].Certificate = "short-mixed-cert"
	}
	state, _ := g.Snapshot(p)
	for i := range d.Certificates {
		m, e := g.StageFrontendTLSMaterial(p, d.Certificates[i].Certificate, state.Version, keys[i])
		if e != nil {
			t.Fatal(e)
		}
		d.Certificates[i].MaterialID = m.ID
	}
	d.HTTPHosts = []string{"business.test"}
	mixedCommit(t, g, p, d, "mixed-web")
	return g, p, a, d, certs[0]
}
func mixedClosed(t *testing.T, c net.Conn, reader *bufio.Reader) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, e := reader.ReadByte()
	if e == nil {
		t.Fatal("connection remained open")
	}
	if n, ok := e.(net.Error); ok && n.Timeout() {
		t.Fatal("connection timed out rather than closed")
	}
}
func TestFrontendMixedExpiryClosesHTTPAndTunnels(t *testing.T) {
	g, _, a, _, public := mixedWebGateway(t, true)
	plain, pr := mixedSocket(t, a.Listen, a.HTTPHost, public, false)
	defer plain.Close()
	secure, sr := mixedSocket(t, a.Listen, a.HTTPHost, public, true)
	defer secure.Close()
	block, _ := pem.Decode(public)
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	time.Sleep(time.Until(leaf.NotAfter) + 150*time.Millisecond)
	mixedClosed(t, plain, pr)
	mixedClosed(t, secure, sr)
	if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("expired material left HTTP listener")
	}
	g.Close()
}
func TestFrontendMixedRevokeClosesPlainWSKeepsWSS(t *testing.T) {
	g, p, a, d, public := mixedWebGateway(t, false)
	plain, pr := mixedSocket(t, a.Listen, a.HTTPHost, public, false)
	defer plain.Close()
	secure, sr := mixedSocket(t, a.Listen, a.HTTPHost, public, true)
	defer secure.Close()
	d.HTTPHosts = []string{}
	mixedCommit(t, g, p, d, "revoke-held-plain-ws")
	mixedClosed(t, plain, pr)
	secure.SetDeadline(time.Now().Add(time.Second))
	secure.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	raw := make([]byte, 9)
	if _, e := io.ReadFull(sr, raw); e != nil || string(raw[2:]) != "echo:hi" {
		t.Fatal("WSS sibling interrupted", e, string(raw))
	}
}

func TestFrontendMixedOldExpiryCannotCloseReplacement(t *testing.T) {
	g, p, a, d, old := mixedWebGateway(t, true)
	secure, sr := mixedSocket(t, a.Listen, a.HTTPHost, old, true)
	defer secure.Close()
	public, key := frontendNamedMaterial(t, "business.test")
	plan, e := g.PreviewPublicCertificate(p, "renewed-mixed-cert", string(public), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "mixed-renew-public"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	material, e := g.StageFrontendTLSMaterial(p, "renewed-mixed-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	d.Certificates[0].Certificate = "renewed-mixed-cert"
	d.Certificates[0].MaterialID = material.ID
	mixedCommit(t, g, p, d, "mixed-renew-before-expiry")
	block, _ := pem.Decode(old)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	time.Sleep(time.Until(leaf.NotAfter) + 150*time.Millisecond)
	frontendPeer(t, a.Listen, public)
	secure.SetDeadline(time.Now().Add(time.Second))
	secure.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	raw := make([]byte, 9)
	if _, e := io.ReadFull(sr, raw); e != nil || string(raw[2:]) != "echo:hi" {
		t.Fatal("stale expiry closed new runtime", e, string(raw))
	}
}
