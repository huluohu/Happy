//go:build linux && amd64 && happy_managed_stcp_owner

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
)

// This opt-in test needs a separately reviewed, matching managed helper next
// to the compiled test executable. It never falls back to an external relay.
func TestOrdinaryManagedSTCPOwnedHostStreams(t *testing.T) {
	if os.Getenv("HAPPY_ORDINARY_OWNED_LOOPBACK_APPROVED") != "1" {
		t.Skip("explicit isolated host loopback approval required")
	}
	if *managedSTCPRoot != "" || *managedSTCPPin != "" || *managedSTCPPreparePins != "" {
		t.Fatal("no existing installation allowed")
	}
	defer func() { *managedSTCPRoot, *managedSTCPPin, *managedSTCPPreparePins = "", "", "" }()
	frpc := os.Getenv("HAPPY_ORDINARY_FRPC")
	pinnedNamedHostBinary(t, frpc, hostFRPCSHA)
	pin := os.Getenv("HAPPY_ORDINARY_REVIEWED_HELPER_SHA256")
	if len(pin) != 64 || pin == hostFRPCSHA || pin == hostFRPSSHA {
		t.Fatal("independent reviewed helper digest required")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	pinnedNamedHostBinary(t, filepath.Join(filepath.Dir(exe), "happy-frp-managed-helper"), pin)
	ctx, cancel := context.WithTimeout(t.Context(), 105*time.Second)
	defer cancel()
	dir := t.TempDir()

	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	data := t.TempDir()
	gateway := newOwnedFRPHTTPFixtureGateway(t)
	type request func(string, string, any, int, any)
	open := func(activate bool) (request, func()) {
		t.Helper()
		tlsHTTP := httptest.NewUnstartedServer(nil)
		t.Cleanup(tlsHTTP.Close)
		addr := tlsHTTP.Listener.Addr().(*net.TCPAddr)
		if !addr.IP.Equal(net.ParseIP("127.0.0.1")) {
			t.Fatal("exact IPv4 loopback required")
		}
		origin := "https://" + addr.String()
		adminPort := addr.Port

		router, e := server.NewWithOrigin(gateway, "unused", origin, nil)
		if e != nil {
			t.Fatal(e)
		}
		native := gateway.AuthenticationMode() == "local-account" && mcpNativeLoopback(addr.String(), addr.String(), "", "")
		if !native {
			t.Fatal("native loopback account fixture required")
		}
		closeOwner, e := configureOwnerSTCP(ctx, router, data, native)
		if e != nil {
			t.Fatal(e)
		}
		stop := sync.OnceFunc(func() { tlsHTTP.Close(); closeOwner() })
		t.Cleanup(stop)
		if activate {
			clients, e := openManagedFRPClients(ctx, data, frpc, hostFRPCSHA, adminPort)
			if e != nil {
				t.Fatal(e)
			}
			router.ConfigureFRPVisitor(clients.slot(0))
			router.ConfigureFRPVisitorSecondary(clients.slot(1))
			router.ConfigureFRPConnector(clients.slot(2))
			router.ConfigureFRPConnectorSecondary(clients.slot(3))

			t.Cleanup(clients.Close)
		}
		tlsHTTP.Config.Handler = router
		tlsHTTP.StartTLS()
		httpClient := tlsHTTP.Client()
		httpClient.Timeout = 48 * time.Second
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

		return call, stop
	}
	var aAccepted atomic.Uint64
	var lis [5]net.Listener
	var ports [5]int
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
				if label == 'a' {
					aAccepted.Add(1)
				}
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
	target(lis[3], 'a')
	target(lis[4], 'b')

	profiles := hostNamedProfiles(t, "ordinary.fixture.test", ports[0], ports[0], ports[3], ports[1], strings.Repeat("a", 64), strings.Repeat("b", 64))
	save := func(name, content string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pins := [5]string{pin}
	certs := [4]string{profiles[0].CA, profiles[0].Certificate, profiles[1].Certificate, profiles[2].Certificate}
	for i, name := range []string{"ca.crt", "server.crt", "a.crt", "b.crt"} {
		save(name, certs[i])
		block, rest := pem.Decode([]byte(certs[i]))
		if block == nil || len(rest) != 0 {
			t.Fatal("invalid owned certificate")
		}
		sum := sha256.Sum256(block.Bytes)
		pins[i+1] = hex.EncodeToString(sum[:])
	}
	save("token", profiles[0].Token)
	save("server.key", profiles[0].PrivateKey)
	var configs [2][3]server.FRPVisitorProfile
	for i, name := range []string{"app-a", "app-b"} {
		p := profiles[1+i]
		p.NamedTLSHost = ""
		p.ServiceName = name
		p.VisitorSecret = strings.Repeat([]string{"b", "c"}[i], 64)
		p.TargetPort, p.VisitorPort = ports[3+i], 0
		configs[i][1] = p
		p.TargetPort, p.VisitorPort = 0, ports[1+i]
		configs[i][2] = p
	}
	const path = "/api/frp-peer/managed-stcp"
	*managedSTCPRoot, *managedSTCPPreparePins = dir, strings.Join(pins[:], ",")
	prepare, closeReview := open(false)
	var ready, proposal, stored frpingress.STCPPrepareResult
	prepare("GET", path, nil, 200, &ready)
	if ready.Status != "prepare" || ready.Pins != pins {
		t.Fatal("wrong reviewed input scope")
	}
	q := frpingress.STCPPrepareRequest{Action: "prepare", First: "app-a", Second: "app-b", Target: "a", Port: ports[0]}
	prepare("POST", path, q, 200, &proposal)
	if proposal.Status != "review" || proposal.Preview == "" || proposal.First != q.First || proposal.Second != q.Second || proposal.Target != q.Target || proposal.Port != q.Port || proposal.Pins != pins || len(proposal.Manifest) != 64 || len(proposal.Digest) != 64 {
		t.Fatal("wrong preparation proposal")
	}
	q.Preview, q.Confirm = proposal.Preview, true
	prepare("POST", path, q, 200, &stored)
	proposal.Status, proposal.Preview = "prepared", ""
	if stored != proposal {
		t.Fatal("saved deployment differs from review")
	}
	closeReview()
	*managedSTCPPreparePins, *managedSTCPPin = "", stored.Digest
	call, _ := open(true)
	command := func(action, want string, version uint64) frpingress.ManagedSTCPResult {
		t.Helper()
		var review, done frpingress.ManagedSTCPResult
		call("POST", path, map[string]any{"action": action}, 200, &review)
		if review.Status != "preview" || review.Preview == "" || review.Digest != stored.Digest || review.Port != ports[0] || review.Version != 1 || review.Service != q.First || review.OtherService != q.Second || review.Receipt != nil {
			t.Fatalf("wrong %s review", action)
		}
		call("POST", path, map[string]any{"action": action, "confirm": true, "preview": review.Preview}, 200, &done)
		review.Preview, review.Status, review.Version = "", want, version
		if done != review {
			t.Fatalf("unexpected %s result: %s", action, done.Status)
		}
		return done
	}
	for i := range 3 {
		if e := lis[i].Close(); e != nil {
			t.Fatal(e)
		}
	}
	command("enroll", "enrolled", 1)
	command("start", "bound", 1)
	peerNames := [2][2]string{{"connector", "visitor"}, {"connector-secondary", "visitor-secondary"}}
	peer := func(i, j int) {
		path := "/api/frp-peer/" + peerNames[i][j]
		var v server.FRPVisitorView
		call("GET", path, nil, 200, &v)
		p := configs[i][j+1]
		{
			if v.State != "unconfigured" {
				t.Fatal("fixture room contains stale profiles")
			}
			call("POST", path, server.FRPVisitorCommand{Action: "save", Revision: v.Revision, Confirm: true, Profile: p}, 200, &v)
		}
		if v.State != "stopped" || v.ServiceName != p.ServiceName || v.NamedTLSHost != p.NamedTLSHost || v.RelayIP != "127.0.0.1" || v.RelayPort != ports[0] {
			t.Fatal("managed client did not retain exact reviewed route")
		}
		call("POST", path, server.FRPVisitorCommand{Action: "start", Revision: v.Revision, Confirm: true}, 200, &v)
		if v.State != "starting" && v.State != "running" {
			t.Fatal("managed client was not started")
		}
	}
	for j := range 2 {
		for i := range 2 {
			peer(i, j)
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
		return net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(ports[1+i])), time.Second)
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
			if e != nil {
				t.Fatal("unexpected A connect result", e)
			}
			_ = conn.SetDeadline(time.Now().Add(9 * time.Second))
			if _, e = fmt.Fprintln(conn, "retired"); e != nil {
				_ = conn.Close()
				t.Fatal("could not send ordinary A payload", e)
			}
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

	oldA := aAccepted.Load()
	r := command("retire", "retired", 2)
	_ = aa.SetReadDeadline(time.Now().Add(4 * time.Second))
	if n, e := aa.Read(make([]byte, 1)); n != 0 || (e != io.EOF && !errors.Is(e, syscall.ECONNRESET)) {
		t.Fatalf("original A not definitely closed: %d %v", n, e)
	}
	if id, e := echo(bb, "same"); e != nil || id != bid {
		t.Fatalf("original B changed: %q %v", id, e)
	}
	noA()

	b2, id2 := wait(1, "b-fresh")
	defer b2.Close()
	if !strings.HasPrefix(id2, "b-") || id2 == bid {
		t.Fatal("new B must reach a different B target connection")
	}
	if id, e := echo(bb, "same-original-after-new"); e != nil || id != bid {
		t.Fatalf("original B no longer usable alongside fresh B: %q %v", id, e)
	}
	var view frpingress.ManagedSTCPResult
	call("GET", path, nil, 200, &view)
	if view.Receipt == nil || *view.Receipt != r {
		t.Fatal("original confirmed retirement receipt missing")
	}
	view.Receipt = nil
	r.Status = "recorded"
	if view != r {
		t.Fatal("recorded retirement scope changed")
	}
	if aAccepted.Load() != oldA {
		t.Fatal("retired A created a new target connection")
	}
	t.Logf("ordinary managed A=%s closed, new A refused, B-original=%s B-fresh=%s, matching owner receipt v%d", aid, bid, id2, view.Version)
}
