//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
)

const hostFRPCSHA = "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e"
const hostFRPSSHA = "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89"

func pinnedNamedHostBinary(t *testing.T, path, pin string) {
	t.Helper()
	canonical, e := filepath.EvalSymlinks(path)
	if e != nil || !filepath.IsAbs(path) || canonical != path || !trustedFRPVisitorBinary(path, pin) {
		t.Fatal("exact host FRP fixture binary missing")
	}
}

func hostNamedProfiles(t *testing.T, name string, ingress, backend, target, visitor int, token, secret string) [3]server.FRPVisitorProfile {
	t.Helper()
	keypair := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return p, k
	}
	pub, key := keypair()
	now := time.Now()
	authority := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caraw, e := x509.CreateCertificate(rand.Reader, authority, authority, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	text := func(kind string, raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}))
	}
	var out [3]server.FRPVisitorProfile
	for i := range out {
		p, k := keypair()
		x := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: authority.NotBefore, NotAfter: authority.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if i == 0 {
			x.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			x.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			x.DNSNames = []string{name}
		}
		raw, e := x509.CreateCertificate(rand.Reader, x, authority, p, key)
		if e != nil {
			t.Fatal(e)
		}
		pk, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		profile := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: ingress, CA: text("CERTIFICATE", caraw),
			Certificate: text("CERTIFICATE", raw), PrivateKey: text("PRIVATE KEY", pk), Token: token, VisitorSecret: secret, NamedTLSHost: name}
		switch i {
		case 0:
			profile.RelayPort = backend
			profile.NamedTLSHost = ""
		case 1:
			profile.TargetPort = target
		case 2:
			profile.VisitorPort = visitor
		}
		out[i] = profile
	}
	return out
}

func TestNamedFRPApprovedHostLoopbackRealManagedStreams(t *testing.T) {
	if os.Getenv("HAPPY_NAMED_HOST_LOOPBACK_APPROVED") != "1" {
		t.Skip("explicit approved owned host loopback slot required")
	}
	frpc, frps := os.Getenv("HAPPY_NAMED_HOST_FRPC"), os.Getenv("HAPPY_NAMED_HOST_FRPS")
	pinnedNamedHostBinary(t, frpc, hostFRPCSHA)
	pinnedNamedHostBinary(t, frps, hostFRPSSHA)
	for _, p := range []string{frpc, frps} {
		cmd := exec.Command(p, "--version")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
		out, e := cmd.Output()
		if e != nil || strings.TrimSpace(string(out)) != "0.72.0" {
			t.Fatal("unreviewed FRP version")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 105*time.Second)
	defer cancel()
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	tlsHTTP := httptest.NewUnstartedServer(nil)
	defer tlsHTTP.Close()
	addr := tlsHTTP.Listener.Addr().(*net.TCPAddr)
	if !addr.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatal("exact IPv4 loopback required")
	}
	origin := "https://" + addr.String()
	adminPort := addr.Port
	router := newNamedHTTPAttestedServerAt(t, origin)
	tlsHTTP.Config.Handler = router
	tlsHTTP.StartTLS()
	httpClient := tlsHTTP.Client()
	httpClient.Timeout = 8 * time.Second
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("fixture refuses redirects") }
	httpClient.Jar, e = cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path string, v any, status int, out any) {
		t.Helper()
		var raw []byte
		if v != nil {
			raw, e = json.Marshal(v)
			if e != nil {
				t.Fatal(e)
			}
		}
		r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		}
		reply, e := httpClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer reply.Body.Close()
		if reply.StatusCode != status {
			t.Fatalf("%s %s: HTTP %d wanted %d", method, path, reply.StatusCode, status)
		}
		if out != nil {
			if e = json.NewDecoder(io.LimitReader(reply.Body, 65536)).Decode(out); e != nil {
				t.Fatal(e)
			}
		}
	}
	call("GET", "/api/auth/mode", nil, 200, nil)
	call("POST", "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic named relay fixture password"}, 200, nil)
	var stamps struct{ OwnerStamp, SessionStamp string }
	call("GET", "/api/state", nil, 200, &stamps)
	if stamps.OwnerStamp == "" || stamps.SessionStamp == "" {
		t.Fatal("real owner stamps missing")
	}
	round := httpClient.Transport
	httpClient.Transport = hostNamedStampTransport{round, stamps.OwnerStamp, stamps.SessionStamp}

	var lis [7]net.Listener
	var ports [7]int
	for i := range lis {
		lis[i], e = net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer lis[i].Close()
		ports[i] = lis[i].Addr().(*net.TCPAddr).Port
	}
	target := func(l net.Listener, label byte) {
		go func() {
			var seq uint64
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				seq++
				id := fmt.Sprintf("%c-%d", label, seq)
				go func(c net.Conn, id string) {
					defer c.Close()
					defer context.AfterFunc(ctx, func() { _ = c.Close() })()
					_ = c.SetDeadline(time.Now().Add(100 * time.Second))
					r := bufio.NewScanner(c)
					r.Buffer(make([]byte, 128), 256)
					for r.Scan() {
						if _, e := fmt.Fprintf(c, "%s:%s\n", id, r.Text()); e != nil {
							return
						}
					}
				}(c, id)
			}
		}()
	}
	target(lis[5], 'a')
	target(lis[6], 'b')
	var manifest namedFRPManifest
	manifest.Version = 1
	manifest.Generation = strings.Repeat("f", 64)
	manifest.ListenPort = uint16(ports[0])
	var configs [2][3]server.FRPVisitorProfile
	for i, name := range []string{"a.frp.test", "b.frp.test"} {
		configs[i] = hostNamedProfiles(t, name, ports[0], ports[1+i], ports[5+i], ports[3+i],
			strings.Repeat([]string{"a", "c"}[i], 64), strings.Repeat([]string{"b", "d"}[i], 64))
		raw, e := json.Marshal(configs[i][0])
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(raw)
		manifest.Services[i].ID = strings.Repeat([]string{"1", "2"}[i], 64)
		manifest.Services[i].Host = name
		manifest.Services[i].Port = uint16(ports[1+i])
		manifest.Services[i].ProfileSHA256 = hex.EncodeToString(h[:])
		if e = root.WriteFile(frpNamedProfiles[i], raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	if e = root.WriteFile(frpNamedManifest, raw, 0600); e != nil {
		t.Fatal(e)
	}
	boot, e := readNamedFRPManifest(root, adminPort)
	if e != nil || boot == nil {
		t.Fatal("owned opt-in manifest invalid", e)
	}
	if e = frpingress.Initialize(root, boot.Binding); e != nil {
		t.Fatal(e)
	}
	for i := range 5 {
		_ = lis[i].Close()
	}
	start := func() func() {
		t.Helper()
		clients, e := openManagedFRPClients(ctx, dir, frpc, hostFRPCSHA, adminPort)
		if e != nil {
			t.Fatal(e)
		}
		router.ConfigureFRPVisitor(clients.slot(0))
		router.ConfigureFRPVisitorSecondary(clients.slot(1))
		router.ConfigureFRPConnector(clients.slot(2))
		router.ConfigureFRPConnectorSecondary(clients.slot(3))
		attached := false
		stop := startOptInNamedFRP(ctx, dir, frps, hostFRPSSHA, adminPort, net.Listen, func(entry namedEntry) {
			attached = true
			router.ConfigureNamedFRP(&namedFRPManagement{entry: entry})
		})
		if !attached {
			stop()
			clients.Close()
			t.Fatal("real named loopback fixture could not attach")
		}
		return sync.OnceFunc(func() { stop(); clients.Close() })
	}
	stop := start()
	defer stop()
	namedView := func() server.NamedFRPPairView {
		var v server.NamedFRPPairView
		call("GET", namedHTTPPath, nil, 200, &v)
		return v
	}
	namedStart := func(i, code int) {
		current := namedView()
		v := current.Services[i]
		revision := v.Revision
		if revision == "" {
			revision = "00"
		}
		var receipt server.NamedFRPControlResult
		call("POST", namedHTTPPath, server.NamedFRPControlRequest{Action: "start", Slot: v.Slot, Version: current.Version, Revision: revision, Confirm: true}, code, &receipt)
		if code == 200 && receipt.Status != "start_requested" {
			t.Fatal("relay not explicitly started")
		}
	}
	peerNames := [2][2]string{{"connector", "visitor"}, {"connector-secondary", "visitor-secondary"}}
	peer := func(i, j int, save bool) {
		path := "/api/frp-peer/" + peerNames[i][j]
		var v server.FRPVisitorView
		call("GET", path, nil, 200, &v)
		p := configs[i][j+1]
		if save {
			if v.State != "unconfigured" {
				t.Fatal("fixture room contains stale profiles")
			}
			call("POST", path, server.FRPVisitorCommand{Action: "save", Revision: v.Revision, Confirm: true, Profile: p}, 200, &v)
		}
		if v.State != "stopped" || v.NamedTLSHost != p.NamedTLSHost || v.RelayIP != "127.0.0.1" || v.RelayPort != ports[0] {
			t.Fatal("managed client did not retain exact reviewed route")
		}
		call("POST", path, server.FRPVisitorCommand{Action: "start", Revision: v.Revision, Confirm: true}, 200, &v)
		if v.State != "starting" && v.State != "running" {
			t.Fatal("managed client was not started")
		}
	}
	for i := range 2 {
		namedStart(i, 200)
	}
	for j := range 2 {
		for i := range 2 {
			peer(i, j, true)
		}
	}
	echo := func(c net.Conn, word string) (string, error) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := fmt.Fprintln(c, word); e != nil {
			return "", e
		}
		line, e := bufio.NewReader(io.LimitReader(c, 256)).ReadString('\n')
		suffix := ":" + word + "\n"
		if e != nil || !strings.HasSuffix(line, suffix) {
			return "", errors.New("fixture echo unavailable")
		}
		return strings.TrimSuffix(line, suffix), nil
	}
	dial := func(i int) (net.Conn, error) {
		return net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(ports[3+i])), time.Second)
	}
	wait := func(i int, word string) (net.Conn, string) {
		until := time.Now().Add(17 * time.Second)
		for time.Now().Before(until) && ctx.Err() == nil {
			if c, e := dial(i); e == nil {
				if id, e := echo(c, word); e == nil {
					return c, id
				}
				_ = c.Close()
			}
			time.Sleep(120 * time.Millisecond)
		}
		t.Fatalf("no managed visitor payload for slot %d", i)
		return nil, ""
	}
	noA := func() {
		for range 2 {
			conn, e := dial(0)
			if errors.Is(e, syscall.ECONNREFUSED) {
				continue
			}
			if e != nil {
				t.Fatal("unexpected A connect result", e)
			}
			_ = conn.SetDeadline(time.Now().Add(9 * time.Second))
			_, _ = fmt.Fprintln(conn, "retired")
			n, e := conn.Read(make([]byte, 1))
			_ = conn.Close()
			if n != 0 || (e != io.EOF && !errors.Is(e, syscall.ECONNRESET)) {
				t.Fatalf("new A not definitely refused: %d %v", n, e)
			}
		}
	}
	aa, aid := wait(0, "a-before")
	defer aa.Close()
	bb, bid := wait(1, "b-before")
	defer bb.Close()
	if !strings.HasPrefix(aid, "a-") || !strings.HasPrefix(bid, "b-") {
		t.Fatal("wrong target identity")
	}
	var r server.NamedFRPControlResult
	call("POST", namedHTTPPath, server.NamedFRPControlRequest{Action: "preview-retirement", Slot: "a", Version: 1}, 200, &r)
	if r.Host != "a.frp.test" || r.OtherHost != "b.frp.test" || r.Preview == "" {
		t.Fatal("wrong named retirement scope")
	}
	retire := server.NamedFRPControlRequest{Action: "retire", Slot: "a", Preview: r.Preview, Confirm: true}
	crossed := retire
	crossed.Slot = "b"
	call("POST", namedHTTPPath, crossed, 409, nil)
	if id, e := echo(aa, "still-a"); e != nil || id != aid {
		t.Fatalf("wrong-slot confirmation changed A: %q %v", id, e)
	}
	if id, e := echo(bb, "still-b"); e != nil || id != bid {
		t.Fatalf("wrong-slot confirmation changed B: %q %v", id, e)
	}
	call("POST", namedHTTPPath, retire, 200, &r)
	if r.Status != "retired" || !r.Durable || !r.Drained || !r.WorkerStopped || !r.SameSiblingObserved {
		t.Fatalf("incomplete retirement %+v", r)
	}
	_ = aa.SetReadDeadline(time.Now().Add(4 * time.Second))
	if n, e := aa.Read(make([]byte, 1)); n != 0 || (e != io.EOF && !errors.Is(e, syscall.ECONNRESET)) {
		t.Fatalf("original A not definitely closed: %d %v", n, e)
	}
	if id, e := echo(bb, "same"); e != nil || id != bid {
		t.Fatalf("original B changed: %q %v", id, e)
	}
	noA()
	call("POST", namedHTTPPath, retire, 409, nil)
	if id, e := echo(bb, "still-same"); e != nil || id != bid {
		t.Fatalf("original B changed after A retry: %q %v", id, e)
	}
	b2, id2 := wait(1, "b-fresh")
	_ = b2.Close()
	if id2 == bid {
		t.Fatal("new B must have a different target accept ID")
	}
	t.Logf("verified explicit native retirement A=%s B-original=%s B-current=%s B-fresh=%s", aid, bid, bid, id2)
	stop()
	reopen := start()
	defer reopen()
	after := namedView()
	if after.Version != 2 || after.Services[0].State != "retired" || after.Services[1].State != "stopped" {
		t.Fatalf("wrong durable named reopen %+v", after)
	}
	namedStart(0, 409)
	namedStart(1, 200)
	for j := range 2 {
		for i := range 2 {
			peer(i, j, false)
		}
	}
	b3, id3 := wait(1, "b-reopened")
	_ = b3.Close()
	noA()
	t.Logf("verified durable named controller reopen A=retired B-new=%s", id3)
}

type hostNamedStampTransport struct {
	next           http.RoundTripper
	owner, session string
}

func (h hostNamedStampTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set("X-Happy-Owner", h.owner)
	r.Header.Set("X-Happy-Session", h.session)
	return h.next.RoundTrip(r)
}
