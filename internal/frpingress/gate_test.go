// Test-only executable witness. This is not a production listener.
// It exercises one shared, fixed loopback ingress with standard TLS mTLS
// on two independently owned backends. It does not claim FRP interoperability.
package frpingress

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const ttl = 2 * time.Second
const serviceA = "a.frp.test"
const serviceB = "b.frp.test"

func fixtureListener(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func fixtureTLS(t *testing.T, name string) (server, client *tls.Config) {
	t.Helper()
	makeKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return pub, key
	}
	pub, key := makeKey()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute * 10), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	root, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(root)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	leaf := func(id int64, use x509.ExtKeyUsage) tls.Certificate {
		lp, lk := makeKey()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(id), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{use}}
		raw, e := x509.CreateCertificate(rand.Reader, tmpl, ca, lp, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: lk}
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leaf(2, x509.ExtKeyUsageServerAuth)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots},
		&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leaf(3, x509.ExtKeyUsageClientAuth)}, RootCAs: roots, ServerName: name}
}
func fileStart(l net.Listener, fn func(net.Conn)) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); fn(c) }()
		}
	}()
	return done
}
func TestOwnedSharedIngressWithdrawOnlyA(t *testing.T)     { testOwnedSharedIngress(t, false) }
func TestOwnedSharedIngressPipeWithdrawOnlyA(t *testing.T) { testOwnedSharedIngress(t, true) }
func testOwnedSharedIngress(t *testing.T, pipes bool) {
	as, ac := fixtureTLS(t, serviceA)
	bs, bc := fixtureTLS(t, serviceB)
	var seq atomic.Int64
	var dialed atomic.Int64
	backend := func(svc string, cfg *tls.Config) func(net.Conn) {
		return func(raw net.Conn) {
			defer raw.Close()
			c := tls.Server(raw, cfg)
			_ = c.SetDeadline(time.Now().Add(5 * ttl))
			if c.Handshake() != nil {
				return
			}
			id := seq.Add(1)
			scanner := bufio.NewScanner(c)
			for scanner.Scan() {
				if _, e := fmt.Fprintf(c, "%s/%d/%s\n", svc, id, scanner.Text()); e != nil {
					return
				}
			}
		}
	}
	var opened []net.Conn
	var connect func(*tls.Config) (net.Conn, error)
	listenerLife, stopListener := context.WithCancel(t.Context())
	defer stopListener()
	var g *Gate
	pipeDialReached := make(chan struct{})
	releaseDial := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDial) }) }
	lateInput := make(chan error, 1)
	var holdA atomic.Bool
	if pipes {
		var wg sync.WaitGroup
		spawn := func(fn func(net.Conn), c net.Conn) { wg.Add(1); go func() { defer wg.Done(); fn(c) }() }
		a := Route{Host: serviceA, Backend: netip.MustParseAddrPort("127.0.0.1:17451")}
		b := Route{Host: serviceB, Backend: netip.MustParseAddrPort("127.0.0.1:17452")}
		var err error
		g, err = newPair(a, b, func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			dialed.Add(1)
			if addr != a.Backend && addr != b.Backend {
				return nil, io.EOF
			}
			left, right := net.Pipe()
			if addr == a.Backend && holdA.Load() {
				close(pipeDialReached)
				<-releaseDial // Deliberately returns even after cancellation.
				spawn(func(raw net.Conn) {
					defer raw.Close()
					_ = raw.SetReadDeadline(time.Now().Add(ttl))
					n, e := raw.Read(make([]byte, 1))
					if n != 0 {
						lateInput <- fmt.Errorf("withheld A backend received bytes")
					} else {
						lateInput <- e
					}
				}, right)
			} else if addr == a.Backend {
				spawn(backend("A", as), right)
			} else {
				spawn(backend("B", bs), right)
			}
			return left, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		connect = func(cfg *tls.Config) (net.Conn, error) {
			left, right := net.Pipe()
			spawn(func(c net.Conn) { g.Serve(listenerLife, c) }, right)
			ctx, cancel := context.WithTimeout(t.Context(), ttl)
			defer cancel()
			c := tls.Client(left, cfg)
			if err := c.HandshakeContext(ctx); err != nil {
				_ = left.Close()
				return nil, err
			}
			return leftTLSConn{Conn: c, raw: left}, nil
		}
		defer wg.Wait()
		defer release()
	} else {
		l, a, b := fixtureListener(t), fixtureListener(t), fixtureListener(t)
		var err error
		g, err = NewPair(Route{Host: serviceA, Backend: netip.MustParseAddrPort(a.Addr().String())}, Route{Host: serviceB, Backend: netip.MustParseAddrPort(b.Addr().String())})
		if err != nil {
			t.Fatal(err)
		}
		done, aDone, bDone := fileStart(l, func(c net.Conn) { g.Serve(listenerLife, c) }), fileStart(a, backend("A", as)), fileStart(b, backend("B", bs))
		defer func() {
			_ = l.Close()
			_ = a.Close()
			_ = b.Close()
			<-done
			<-aDone
			<-bDone
		}()
		connect = func(cfg *tls.Config) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(t.Context(), ttl)
			defer cancel()
			return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp4", l.Addr().String())
		}
	}
	defer func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}()
	dial := func(cfg *tls.Config) (net.Conn, error) {
		c, err := connect(cfg)
		if err == nil {
			opened = append(opened, c)
		}
		return c, err
	}
	good := func(cfg *tls.Config) net.Conn {
		c, e := dial(cfg)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	exchange := func(c net.Conn, want string) string {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(ttl))
		if _, e := fmt.Fprintln(c, want); e != nil {
			t.Fatal(e)
		}
		got, e := bufio.NewReader(c).ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		return got
	}
	before := dialed.Load()
	for _, host := range []string{"127.0.0.1", "unknown.frp.test"} {
		wrong := ac.Clone()
		wrong.ServerName = host
		if _, err := dial(wrong); err == nil {
			t.Fatalf("unauthorized SNI admitted: %s", host)
		}
	}
	if pipes && dialed.Load() != before {
		t.Fatal("unknown/absent SNI reached backend")
	}
	badRoot := ac.Clone()
	badRoot.RootCAs = bc.RootCAs
	if _, err := dial(badRoot); err == nil {
		t.Fatal("unexpected backend CA accepted")
	}
	badPeer := ac.Clone()
	badPeer.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &bc.Certificates[0], nil }
	if bad, e := dial(badPeer); e == nil {
		_ = bad.SetDeadline(time.Now().Add(ttl))
		_, _ = fmt.Fprintln(bad, "wrong CA")
		if n, e := bad.Read(make([]byte, 1)); n != 0 || e == nil {
			t.Fatalf("A accepted B client CA: %d %v", n, e)
		} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
			t.Fatalf("A did not reject wrong client CA: %v", e)
		}
		_ = bad.Close()
	}
	aa, bb := good(ac), good(bc)
	if found := exchange(aa, "original"); !strings.HasPrefix(found, "A/") {
		t.Fatal(found)
	}
	first := exchange(bb, "original")
	if !strings.HasPrefix(first, "B/") {
		t.Fatal(first)
	}
	// Recognize and withdraw only A. Existing credentials are deliberately
	// reused on the negative check; no broad/administrative network endpoints.
	var pending chan error
	if pipes {
		holdA.Store(true)
		pending = make(chan error, 1)
		go func() {
			c, err := connect(ac)
			if c != nil {
				_ = c.Close()
			}
			pending <- err
		}()
		select {
		case <-pipeDialReached:
		case <-time.After(ttl):
			t.Fatal("queued A dial missing")
		}
	}
	if pipes {
		deadline, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		receipt, err := g.Withdraw(deadline, Primary)
		cancel()
		if !errors.Is(err, ErrDrainUnconfirmed) || receipt.Drained || receipt.Slot != Primary {
			t.Fatalf("dial was still queued: false proof %+v %v", receipt, err)
		}
		if _, err := dial(ac); err == nil {
			t.Fatal("A reopened while drain was unknown")
		}
		if found := exchange(bb, "pending"); found != strings.Replace(first, "/original\n", "/pending\n", 1) {
			t.Fatal(found)
		}
		release()
		select {
		case err := <-pending:
			if err == nil {
				t.Fatal("queued A connected after withdrawal")
			}
		case <-time.After(ttl):
			t.Fatal("queued A remained pending")
		}
		select {
		case err := <-lateInput:
			if err != io.EOF {
				t.Fatalf("late backend was not closed without input: %v", err)
			}
		case <-time.After(ttl):
			t.Fatal("late backend remained open")
		}
	}
	drainCtx, cancelDrain := context.WithTimeout(t.Context(), ttl)
	defer cancelDrain()
	receipt, err := g.Withdraw(drainCtx, Primary)
	if err != nil || !receipt.Drained || receipt.Slot != Primary {
		t.Fatalf("missing settled receipt %+v %v", receipt, err)
	}
	_ = aa.SetReadDeadline(time.Now().Add(ttl))
	if n, err := aa.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("A original not closed: %d %v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("A stalled rather than closed: %v", err)
	}
	if _, err := dial(ac); err == nil {
		t.Fatal("A new TLS connection was admitted")
	}
	if found := exchange(bb, "continued"); found != strings.Replace(first, "/original\n", "/continued\n", 1) {
		t.Fatalf("original B stream or backend identity changed: first %q then %q", first, found)
	}
	if found := exchange(good(bc), "new"); !strings.HasPrefix(found, "B/") || found == strings.Replace(first, "/original\n", "/new\n", 1) {
		t.Fatal(found)
	}
	stopListener()
	if pipes {
		_ = bb.SetReadDeadline(time.Now().Add(ttl))
		if n, err := bb.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("listener cancellation did not release B: %d %v", n, err)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("listener cancellation stalled B")
		}
		g.mu.Lock()
		bWithdrawn := g.states[Secondary].withdrawn
		g.mu.Unlock()
		if bWithdrawn {
			t.Fatal("listener cancellation became a withdrawal")
		}
	}
}

// Closing the owned pipe immediately mirrors ingress revocation and avoids
// a synthetic TLS close_notify blocking on a synchronous net.Pipe.
type leftTLSConn struct {
	net.Conn
	raw net.Conn
}

func (c leftTLSConn) Close() error { return c.raw.Close() }

func TestIngressRejectsUnfixedRouteConfiguration(t *testing.T) {
	a := Route{Host: serviceA, Backend: netip.MustParseAddrPort("127.0.0.1:17451")}
	b := Route{Host: serviceB, Backend: netip.MustParseAddrPort("127.0.0.1:17452")}
	for _, bad := range []Route{
		{Host: "*", Backend: b.Backend},
		{Host: "B.frp.test", Backend: b.Backend},
		{Host: serviceA, Backend: b.Backend},
		{Host: serviceB, Backend: a.Backend},
		{Host: serviceB, Backend: netip.MustParseAddrPort("0.0.0.0:17452")},
		{Host: serviceB, Backend: netip.MustParseAddrPort("127.0.0.2:17452")},
	} {
		if _, err := NewPair(a, bad); err != ErrInvalidRoute {
			t.Fatalf("accepted invalid route: %+v (%v)", bad, err)
		}
	}
	if _, err := NewPair(a, b); err != nil {
		t.Fatal(err)
	}
}
