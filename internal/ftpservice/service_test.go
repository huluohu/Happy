package ftpservice

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"happy.local/happy/internal/webdavservice"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type testAccess struct {
	ctx     context.Context
	cancel  context.CancelFunc
	subject string
	probe   func() error
	mu      sync.Mutex
}

func (a *testAccess) ServiceID() string        { return "ftp-fixture" }
func (a *testAccess) SubjectID() string        { return a.subject }
func (a *testAccess) Context() context.Context { return a.ctx }
func (a *testAccess) Check() error {
	if a.probe != nil {
		if e := a.probe(); e != nil {
			return e
		}
	}
	return a.ctx.Err()
}
func (a *testAccess) Close() {}
func (a *testAccess) AdmitMutation(fn func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.Check(); e != nil {
		return e
	}
	return fn()
}

type testAuthority struct {
	mu     sync.Mutex
	issued map[string][]*testAccess
	probe  func() error
}

func (a *testAuthority) Authenticate(ctx context.Context, peer netip.Addr, user, password string) (Access, error) {
	if password != "separate synthetic business secret" || (user != "alice" && user != "bob") {
		return nil, os.ErrPermission
	}
	c, cancel := context.WithCancel(ctx)
	grant := &testAccess{ctx: c, cancel: cancel, subject: "ftp-sub-" + user, probe: a.probe}
	a.mu.Lock()
	a.issued[user] = append(a.issued[user], grant)
	a.mu.Unlock()
	return grant, nil
}
func certFixture(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned FTPS"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	priv, _ := x509.MarshalECPrivateKey(key)
	cert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(mustCert(t, der))
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
}
func mustCert(t *testing.T, b []byte) *x509.Certificate {
	c, e := x509.ParseCertificate(b)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func freePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func fixture(t *testing.T, version uint16) (*Service, *tls.Config, *testAuthority) {
	return fixtureMode(t, version, false)
}
func fixtureMode(t *testing.T, version uint16, implicit bool) (*Service, *tls.Config, *testAuthority) {
	t.Helper()
	serverTLS, clientTLS := certFixture(t)
	serverTLS.MinVersion = version
	serverTLS.MaxVersion = version
	clientTLS.MinVersion = version
	clientTLS.MaxVersion = version
	directory, e := os.MkdirTemp(".", "ftps-owned-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	root, e := os.OpenRoot(directory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	store, e := webdavservice.CreatePrivate(root, "ftp-fixture", webdavservice.Limits{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { store.Close() })
	auth := &testAuthority{issued: map[string][]*testAccess{}}
	port := freePort(t)
	s, e := Start(context.Background(), Config{ImplicitTLS: implicit, ControlListen: "127.0.0.1:0", PassiveFirst: port, PassiveLast: port, AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, ServiceID: "ftp-fixture", IdleTimeout: 2 * time.Second, TransferTimeout: 5 * time.Second}, serverTLS, auth, store)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if e := s.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	return s, clientTLS, auth
}

type client struct {
	raw  net.Conn
	ctrl *textproto.Conn
	cfg  *tls.Config
}

func dial(t *testing.T, address string, cfg *tls.Config, user string) *client {
	t.Helper()
	raw, e := net.DialTimeout("tcp4", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	raw.SetDeadline(time.Now().Add(6 * time.Second))
	c := &client{raw: raw, ctrl: textproto.NewConn(raw), cfg: cfg}
	if _, _, e = c.ctrl.ReadResponse(220); e != nil {
		t.Fatal(e)
	}
	c.command(t, 234, "AUTH TLS")
	secured := tls.Client(raw, cfg)
	if e = secured.Handshake(); e != nil {
		t.Fatal(e)
	}
	c.ctrl = textproto.NewConn(secured)
	c.raw = secured
	c.command(t, 331, "USER "+user)
	c.command(t, 230, "PASS separate synthetic business secret")
	c.command(t, 200, "PBSZ 0")
	c.command(t, 200, "PROT P")
	c.command(t, 200, "TYPE I")
	t.Cleanup(func() { c.raw.Close() })
	return c
}
func (c *client) command(t *testing.T, want int, cmd string) string {
	t.Helper()
	if e := c.ctrl.PrintfLine("%s", cmd); e != nil {
		t.Fatal(e)
	}
	_, msg, e := c.ctrl.ReadResponse(want)
	if e != nil {
		t.Fatalf("%s: %v", strings.Fields(cmd)[0], e)
	}
	return msg
}
func (c *client) passive(t *testing.T) (string, int) {
	t.Helper()
	msg := c.command(t, 229, "EPSV")
	p := strings.Split(msg, "|")
	if len(p) < 4 {
		t.Fatal(msg)
	}
	port, e := strconv.Atoi(p[3])
	if e != nil {
		t.Fatal(e)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), port
}
func (c *client) data(t *testing.T, command string, body []byte) ([]byte, bool) {
	t.Helper()
	address, _ := c.passive(t)
	raw, e := net.DialTimeout("tcp4", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	d := tls.Client(raw, c.cfg)
	c.command(t, 150, command)
	if e = d.Handshake(); e != nil {
		t.Fatal(e)
	}
	resumed := d.ConnectionState().DidResume
	if body != nil {
		_, e = d.Write(body)
		if e != nil {
			t.Fatal(e)
		}
		d.Close()
	} else {
		body, e = io.ReadAll(d)
		if e != nil {
			t.Fatal(e)
		}
		d.Close()
	}
	if _, _, e = c.ctrl.ReadResponse(226); e != nil {
		t.Fatal(e)
	}
	return body, resumed
}
func TestRealFTPSOwnedUploadDownloadAndControlSessionBinding(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			s, base, _ := fixture(t, v)
			alice := dial(t, s.Address(), base.Clone(), "alice")
			bobTLS := base.Clone()
			bobTLS.ClientSessionCache = tls.NewLRUClientSessionCache(8)
			bob := dial(t, s.Address(), bobTLS, "bob")
			body := bytes.Repeat([]byte("owned private FTPS bytes\x00"), 4096)
			if _, resumed := alice.data(t, "STOR /owned.bin", body); !resumed {
				t.Fatal("legal data not resumed")
			}
			got, resumed := alice.data(t, "RETR /owned.bin", nil)
			if !bytes.Equal(got, body) || !resumed {
				t.Fatal("actual stream mismatch or unbound TLS")
			}
			bob.command(t, 550, "SIZE /owned.bin")
			address, port := alice.passive(t)
			if other, e := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), 50*time.Millisecond); e == nil {
				other.Close()
				t.Fatal("passive socket was wildcard-bound")
			}
			attackRaw, e := net.DialTimeout("tcp4", address, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			attackRaw.SetDeadline(time.Now().Add(2 * time.Second))
			attack := tls.Client(attackRaw, bobTLS)
			alice.command(t, 150, "RETR /owned.bin")
			if e = attack.Handshake(); e == nil {
				// TLS1.3's client Finished can precede the server's VerifyConnection
				// rejection. Require a real alert/closure and zero application bytes.
				n, readErr := attack.Read(make([]byte, 1))
				if n != 0 || readErr == nil {
					t.Fatal("foreign control ticket disclosed application bytes", n, readErr)
				}
			}
			attackRaw.Close()
			if _, _, e = alice.ctrl.ReadResponse(550); e != nil {
				t.Fatal(e)
			}
			got, resumed = alice.data(t, "RETR /owned.bin", nil)
			if !bytes.Equal(got, body) || !resumed {
				t.Fatal("failed hijack broke lawful session")
			}
			alice.command(t, 421, "PORT 127,0,0,1,123,45")
		})
	}
}

func rejectDataTicket(t *testing.T, owner *client, foreign *tls.Config) {
	t.Helper()
	address, _ := owner.passive(t)
	raw, e := net.DialTimeout("tcp4", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(2 * time.Second))
	attackConfig := foreign.Clone()
	attackConfig.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	if ticket, ok := foreign.ClientSessionCache.Get(foreign.ServerName); ok {
		attackConfig.ClientSessionCache.Put(foreign.ServerName, ticket)
	}
	d := tls.Client(raw, attackConfig)
	owner.command(t, 150, "RETR /owned.bin")
	if e = d.Handshake(); e == nil {
		n, readErr := d.Read(make([]byte, 1))
		if n != 0 || readErr == nil {
			t.Fatal("foreign control ticket read bytes", n, readErr)
		}
	}
	if _, _, e = owner.ctrl.ReadResponse(550); e != nil {
		t.Fatal(e)
	}
}
func TestFTPSRevokeRollsBackAndStoppedSessionTicketsCannotBeReused(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			s, base, auth := fixture(t, v)
			aliceTLS := base.Clone()
			alice := dial(t, s.Address(), aliceTLS, "alice")
			_, _ = alice.data(t, "STOR /owned.bin", []byte("must remain private"))
			secondTLS := base.Clone()
			secondTLS.ClientSessionCache = tls.NewLRUClientSessionCache(8)
			second := dial(t, s.Address(), secondTLS, "alice")
			rejectDataTicket(t, alice, secondTLS)
			// Retain a real open data stream while the independently issued business grant is revoked.
			address, port := second.passive(t)
			raw, e := net.DialTimeout("tcp4", address, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			raw.SetDeadline(time.Now().Add(3 * time.Second))
			data := tls.Client(raw, secondTLS)
			second.command(t, 150, "STOR /revoked.bin")
			if e = data.Handshake(); e != nil {
				t.Fatal(e)
			}
			if !data.ConnectionState().DidResume {
				t.Fatal("revocation test lacks lawful session")
			}
			if _, e = data.Write(bytes.Repeat([]byte("staged-revoked"), 1024)); e != nil {
				t.Fatal(e)
			}
			auth.mu.Lock()
			grant := auth.issued["alice"][1]
			auth.mu.Unlock()
			grant.mu.Lock()
			grant.cancel()
			grant.mu.Unlock()
			n, e := data.Read(make([]byte, 1))
			data.Close()
			if n != 0 || e == nil {
				t.Fatal("revoked data stayed open", n, e)
			}
			freshTLS := base.Clone()
			freshTLS.ClientSessionCache = tls.NewLRUClientSessionCache(8)
			fresh := dial(t, s.Address(), freshTLS, "alice")
			fresh.command(t, 550, "SIZE /revoked.bin")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if e = s.Close(ctx); e != nil {
				t.Fatal("close failed to drain", e)
			}
			select {
			case <-s.Done():
			default:
				t.Fatal("close returned before done")
			}
			for _, bind := range []string{s.Address(), net.JoinHostPort("127.0.0.1", strconv.Itoa(port))} {
				l, e := net.Listen("tcp4", bind)
				if e != nil {
					t.Fatal("socket retained after Close", bind, e)
				}
				l.Close()
			}
			// Same certificate, address, resource store and old cached ticket; only the new
			// control session identity and freshly random ticket key have changed.
			serverTLS := s.tls.Clone()
			serverTLS.GetConfigForClient = nil
			cfg := s.cfg
			cfg.ControlListen = s.Address()
			restarted, e := Start(context.Background(), cfg, serverTLS, auth, s.resources)
			if e != nil {
				t.Fatal(e)
			}
			defer restarted.Close(context.Background())
			newTLS := base.Clone()
			newTLS.ClientSessionCache = tls.NewLRUClientSessionCache(8)
			newClient := dial(t, restarted.Address(), newTLS, "alice")
			rejectDataTicket(t, newClient, aliceTLS)
			got, resumed := newClient.data(t, "RETR /owned.bin", nil)
			if string(got) != "must remain private" || !resumed {
				t.Fatal("restart lost owned bytes or lawful binding")
			}
		})
	}
}
func TestFTPSPlaintextAndManagementPasswordNeverAuthenticate(t *testing.T) {
	s, cfg, auth := fixture(t, tls.VersionTLS13)
	raw, e := net.DialTimeout("tcp4", s.Address(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(3 * time.Second))
	c := textproto.NewConn(raw)
	if _, _, e = c.ReadResponse(220); e != nil {
		t.Fatal(e)
	}
	c.PrintfLine("USER alice")
	if _, _, e = c.ReadResponse(421); e != nil {
		t.Fatal(e)
	}
	auth.mu.Lock()
	count := len(auth.issued)
	auth.mu.Unlock()
	if count != 0 {
		t.Fatal("plaintext business authority invoked")
	}
	raw.Close()
	raw, e = net.DialTimeout("tcp4", s.Address(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(3 * time.Second))
	c = textproto.NewConn(raw)
	if _, _, e = c.ReadResponse(220); e != nil {
		t.Fatal(e)
	}
	c.PrintfLine("AUTH TLS")
	if _, _, e = c.ReadResponse(234); e != nil {
		t.Fatal(e)
	}
	d := tls.Client(raw, cfg)
	if e = d.Handshake(); e != nil {
		t.Fatal(e)
	}
	secure := textproto.NewConn(d)
	secure.PrintfLine("USER alice")
	if _, _, e = secure.ReadResponse(331); e != nil {
		t.Fatal(e)
	}
	secure.PrintfLine("PASS synthetic management secret")
	if _, _, e = secure.ReadResponse(530); e != nil {
		t.Fatal(e)
	}
	auth.mu.Lock()
	count = len(auth.issued)
	auth.mu.Unlock()
	if count != 0 {
		t.Fatal("management credential became business grant")
	}
}

func TestFTPSAuthorityCallbacksDoNotHoldTransportLock(t *testing.T) {
	s, cfg, auth := fixture(t, tls.VersionTLS13)
	auth.probe = func() error {
		if !s.mu.TryLock() {
			return errors.New("authority callback called under transport lock")
		}
		s.mu.Unlock()
		return nil
	}
	c := dial(t, s.Address(), cfg, "alice")
	_, _ = c.data(t, "STOR /lock-order.bin", []byte("owned"))
}

func TestFTPSRevokeSynchronouslyClosesExistingControlAndPassiveLeases(t *testing.T) {
	s, cfg, _ := fixture(t, tls.VersionTLS13)
	c := dial(t, s.Address(), cfg, "alice")
	address, _ := c.passive(t)
	s.Revoke()
	for _, bind := range []string{s.Address(), address} {
		l, e := net.Listen("tcp4", bind)
		if e != nil {
			t.Fatal("Revoke returned with existing listener open", bind, e)
		}
		l.Close()
	}
	c.raw.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := c.raw.Read(make([]byte, 1)); e == nil {
		t.Fatal("Revoke returned with control live")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
}

func TestImplicitFTPSRejectsPlaintextAndUsesRealTLSControlData(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s, cfg, auth := fixtureMode(t, version, true)
			raw, e := net.DialTimeout("tcp4", s.Address(), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			raw.SetDeadline(time.Now().Add(300 * time.Millisecond))
			raw.Write([]byte("USER alice\r\nPASS separate synthetic business secret\r\n"))
			plain := textproto.NewConn(raw)
			code, _, plainErr := plain.ReadResponse(0)
			raw.Close()
			if plainErr == nil && code == 220 {
				t.Fatal("implicit FTPS leaked a plaintext FTP banner and trusted the mode flag")
			}
			auth.mu.Lock()
			issued := len(auth.issued)
			auth.mu.Unlock()
			if issued != 0 {
				t.Fatal("implicit listener authenticated a plaintext password")
			}
			raw, e = net.DialTimeout("tcp4", s.Address(), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			raw.SetDeadline(time.Now().Add(4 * time.Second))
			secure := tls.Client(raw, cfg)
			if e = secure.Handshake(); e != nil {
				raw.Close()
				t.Fatal(e)
			}
			c := &client{raw: secure, ctrl: textproto.NewConn(secure), cfg: cfg}
			defer c.raw.Close()
			if _, _, e = c.ctrl.ReadResponse(220); e != nil {
				t.Fatal(e)
			}
			c.command(t, 331, "USER alice")
			c.command(t, 230, "PASS separate synthetic business secret")
			c.command(t, 200, "PBSZ 0")
			c.command(t, 200, "PROT P")
			c.command(t, 200, "TYPE I")
			if _, resumed := c.data(t, "STOR /implicit.bin", []byte("real implicit TLS bytes")); !resumed {
				t.Fatal("implicit data not control-bound")
			}
			body, resumed := c.data(t, "RETR /implicit.bin", nil)
			if string(body) != "real implicit TLS bytes" || !resumed {
				t.Fatal("implicit wire bytes/session mismatch")
			}
		})
	}
}

func TestFTPSListenerOccupancyUsesOwnedControlAndReservedPort(t *testing.T) {
	s, tlsConfig, _ := fixture(t, tls.VersionTLS12)
	require := func(control, passive int) {
		t.Helper()
		counts := s.Occupancy()
		if counts == nil || counts.ControlConnections != control || counts.PassivePortsReserved != passive {
			t.Fatalf("unexpected owned listener occupancy: %+v", counts)
		}
	}
	require(0, 0)
	c := dial(t, s.Address(), tlsConfig, "alice")
	require(1, 0)
	c.passive(t)
	require(1, 1)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.Occupancy() != nil {
		t.Fatal("closed listener reported occupancy")
	}
}

func TestPrivateFTPSAdmissionIsSeparateAndExact(t *testing.T) {
	good := Config{
		ControlListen: "192.168.254.253:21121", PassiveFirst: 21200, PassiveLast: 21207,
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("192.168.254.252/32")}, ServiceID: "test",
	}
	if _, err := validate(good); err == nil {
		t.Fatal("ordinary FTPS gained a private bind")
	}
	if _, err := validateEndpoint(good, true); err != nil {
		t.Fatal("dedicated IPv4 peer rejected", err)
	}
	for _, tc := range []struct {
		name, listen string
		peers        []string
	}{
		{"public", "8.8.8.8:21121", []string{"192.168.254.252/32"}},
		{"all interfaces", "0.0.0.0:21121", []string{"192.168.254.252/32"}},
		{"range", good.ControlListen, []string{"192.168.254.0/24"}},
		{"mixed", good.ControlListen, []string{"192.168.254.252/32", "192.168.254.251/32"}},
		{"same", good.ControlListen, []string{"192.168.254.253/32"}},
		{"ephemeral", "192.168.254.253:0", []string{"192.168.254.252/32"}},
		{"collision", "192.168.254.253:21204", []string{"192.168.254.252/32"}},
		{"link-local", good.ControlListen, []string{"169.254.0.5/32"}},
		{"loopback", good.ControlListen, []string{"127.0.0.1/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			bad.ControlListen = tc.listen
			bad.AllowedClients = nil
			for _, p := range tc.peers {
				bad.AllowedClients = append(bad.AllowedClients, netip.MustParsePrefix(p))
			}
			if _, err := validateEndpoint(bad, true); err == nil {
				t.Fatal("accepted invalid private route")
			}
		})
	}
}
func TestRevokedGrantCannotReservePassivePortBeforeCallback(t *testing.T) {
	s, cfg, auth := fixture(t, tls.VersionTLS13)
	alice := dial(t, s.Address(), cfg.Clone(), "alice")
	bobTLS := cfg.Clone()
	bobTLS.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	bob := dial(t, s.Address(), bobTLS, "bob")
	s.mu.Lock()
	rec := s.sessions[alice.raw.LocalAddr().String()]
	s.mu.Unlock()
	if rec == nil || rec.cc == nil || rec.stopAccess == nil {
		t.Fatal("authenticated TLS control lacks its owned session")
	}
	defer s.closeSession(rec)
	// Freeze only the asynchronous cleanup, not the grant revocation.
	// This deterministically exercises the pending callback interleaving.
	if !rec.stopAccess() {
		t.Fatal("expected live callback")
	}
	auth.mu.Lock()
	grant := auth.issued["alice"][0]
	auth.mu.Unlock()
	grant.cancel()
	if rec.ctx.Err() != nil {
		t.Fatal("session already closed; cannot witness pending callback")
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.PassiveFirst))
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	wrapped, err := s.WrapPassiveListenerForClient(rec.cc, listener)
	if wrapped != nil {
		defer wrapped.Close()
	}
	if !errors.Is(err, ErrPolicy) || wrapped != nil {
		t.Fatalf("canceled authorization reserved a passive socket: listener=%t error=%v", wrapped != nil, err)
	}
	if n := s.Occupancy().PassivePortsReserved; n != 0 {
		t.Fatalf("canceled grant changed occupancy: %d", n)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := bob.data(t, "STOR /sibling.txt", []byte("live grant")); !ok {
		t.Fatal("independent valid TLS session lost its passive transfer")
	}
	data, ok := bob.data(t, "RETR /sibling.txt", nil)
	if !ok || !bytes.Equal(data, []byte("live grant")) {
		t.Fatalf("live sibling bytes: %q, success=%t", data, ok)
	}
}

func TestRealFTPSDeclaredUploadLengthRejectsShortLongAndAborted(t *testing.T) {
	s, base, _ := fixture(t, tls.VersionTLS13)
	connect := func(user string) *client {
		t.Helper()
		cfg := base.Clone()
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(8)
		return dial(t, s.Address(), cfg, user)
	}
	begin := func(c *client, name string) *tls.Conn {
		t.Helper()
		address, _ := c.passive(t)
		raw, err := net.DialTimeout("tcp4", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		data := tls.Client(raw, c.cfg)
		c.command(t, 150, "STOR "+name)
		if err = data.Handshake(); err != nil || !data.ConnectionState().DidResume {
			t.Fatalf("data TLS did not lawfully resume: %v", err)
		}
		return data
	}
	unconfirmed := func(c *client, name, payload string, length int, abort bool) {
		t.Helper()
		c.command(t, 200, fmt.Sprintf("ALLO %d", length))
		data := begin(c, name)
		if _, e := io.WriteString(data, payload); e != nil {
			t.Fatal(e)
		}
		if abort {
			c.command(t, 426, "ABOR")
			if _, _, e := c.ctrl.ReadResponse(226); e != nil {
				t.Fatal(e)
			}
		}
		_ = data.Close()
		if !abort {
			_, msg, e := c.ctrl.ReadResponse(550)
			if e != nil || !strings.Contains(msg, "declared length") {
				t.Fatalf("mismatching STOR did not reject before publishing: %q %v", msg, e)
			}
		}
	}
	alice, bob := connect("alice"), connect("bob")
	original := []byte("old Alice payload")
	_, _ = alice.data(t, "STOR same.bin", original)
	_, _ = bob.data(t, "STOR same.bin", []byte("Bob is independent"))
	alice.command(t, 550, "ALLO -1")
	alice.command(t, 550, fmt.Sprintf("ALLO %d", s.resources.Limits().MaxFileBytes+1))
	unconfirmed(alice, "same.bin", "short", 10, false) // deliberate TLS close_notify before declared end
	unconfirmed(alice, "same.bin", "too long", 3, false)
	unconfirmed(alice, "same.bin", "aborted", 10, true)
	for _, n := range []string{"short.bin", "long.bin", "aborted.bin"} {
		length, abort := 8, false
		if n == "long.bin" {
			length = 2
		}
		if n == "aborted.bin" {
			abort = true
		}
		unconfirmed(alice, n, "bytes", length, abort)
		alice.command(t, 550, "SIZE "+n)
	}
	if got, _ := alice.data(t, "RETR same.bin", nil); !bytes.Equal(got, original) {
		t.Fatal("mismatches or ABOR overwrote the committed upload")
	}
	if got, _ := bob.data(t, "RETR same.bin", nil); string(got) != "Bob is independent" {
		t.Fatal("an account declaration changed another subject's content")
	}
	// No declaration can survive an ABOR before STOR, a rejected new ALLO
	// or movement to another directory on this authenticated control.
	alice.command(t, 200, "ALLO 17")
	alice.command(t, 226, "ABOR")
	_, _ = alice.data(t, "STOR after-idle-abort.bin", []byte("legacy"))
	alice.command(t, 200, "ALLO 17")
	alice.command(t, 501, "ALLO invalid")
	_, _ = alice.data(t, "STOR after-invalid.bin", []byte("legacy"))
	alice.command(t, 257, "MKD sub")
	alice.command(t, 200, "ALLO 17")
	alice.command(t, 250, "CWD sub")
	_, _ = alice.data(t, "STOR moved.bin", []byte("legacy"))
	alice.command(t, 250, "CWD /")
	// Declared uploads are not REST writes into a previous committed prefix.
	alice.command(t, 200, "ALLO 4")
	alice.command(t, 350, "REST 2")
	alice.passive(t)
	alice.command(t, 550, "STOR same.bin")
	if got, _ := alice.data(t, "RETR same.bin", nil); !bytes.Equal(got, original) {
		t.Fatal("REST wrote into the committed prefix")
	}
	// Only a fresh declaration on the new control can qualify the next upload.
	alice.command(t, 200, "ALLO 17")
	_ = alice.raw.Close()
	fresh := connect("alice")
	_, _ = fresh.data(t, "STOR new-control.bin", []byte("legacy"))
	fresh.command(t, 200, "ALLO 6")
	_, _ = fresh.data(t, "STOR same.bin", []byte("exact!"))
	if got, _ := fresh.data(t, "RETR same.bin", nil); string(got) != "exact!" {
		t.Fatal("full retry did not publish exact bytes")
	}
	fresh.command(t, 200, "ALLO 0")
	_, _ = fresh.data(t, "STOR zero.bin", []byte{})
	if got, _ := fresh.data(t, "RETR zero.bin", nil); len(got) != 0 {
		t.Fatal("a declared empty upload was not empty")
	}
}
