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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
)

// This opt-in test needs a separately reviewed, matching managed helper next
// to the compiled test executable. It never falls back to an external relay.
func TestOrdinaryManagedSTCPOwnedHostStreams(t *testing.T) {
	runOrdinaryManagedSTCPOwnedHost(t, false)
}

func TestOrdinaryManagedSTCPOwnedColdOwner(t *testing.T) {
	if os.Getenv("HAPPY_ORDINARY_OWNED_COLD_APPROVED") != "1" {
		t.Skip("additional cold owner test approval required")
	}
	runOrdinaryManagedSTCPOwnedHost(t, true)
}

func runOrdinaryManagedSTCPOwnedHost(t *testing.T, cold bool) {
	if os.Getenv("HAPPY_ORDINARY_OWNED_LOOPBACK_APPROVED") != "1" {
		t.Skip("explicit isolated host loopback approval required")
	}
	second := cold && os.Getenv("HAPPY_ORDINARY_COLD_CHILD") == "1"
	if !second && (*managedSTCPRoot != "" || *managedSTCPPin != "" || *managedSTCPPreparePins != "" || managedSTCPResumePin != "") {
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
	var ports [5]int
	var handoff ordinaryOwnerHandoff
	var gateway *core.Gateway
	var data, dir, work string
	if second {
		work, e = os.Getwd()
		if e != nil {
			t.Fatal(e)
		}
		data, dir = filepath.Join(work, "data"), filepath.Join(work, "profile")
		handoff = receiveOrdinaryOwnerHandoff(t, exe, dir)
		ports = handoff.Ports
		gateway, e = core.Open(filepath.Join(data, "state.json"))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(gateway.Close)
	} else {
		work = t.TempDir()
		data, dir = filepath.Join(work, "data"), filepath.Join(work, "profile")
		for _, folder := range []string{data, dir} {
			if e := os.Mkdir(folder, 0700); e != nil {
				t.Fatal(e)
			}
		}
		gateway = seedOwnedFRPHTTPFixtureGateway(t, filepath.Join(data, "state.json"))
	}
	var session [32]byte
	var closeClients func()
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
		if second && handoff.CheckStale {
			if closeOwner != nil {
				closeOwner()
				t.Fatal("old ledger pin installed an owner")
			}
			if !errors.Is(e, frpingress.ErrRetirementUnavailable) {
				t.Fatal("old ledger pin not refused by owner configuration")
			}
			return nil, nil
		}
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

			closeClients = sync.OnceFunc(clients.Close)
			t.Cleanup(closeClients)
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
		session = sha256.Sum256([]byte(stamps.SessionStamp))
		round := httpClient.Transport
		httpClient.Transport = hostNamedStampTransport{round, stamps.OwnerStamp, stamps.SessionStamp}

		return call, stop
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
	const path = "/api/frp-peer/managed-stcp"
	peerNames := [2][2]string{{"connector", "visitor"}, {"connector-secondary", "visitor-secondary"}}
	if second {
		call, stop := open(true)
		if handoff.CheckStale {
			gateway.Close()
			fmt.Println("cold-owner-rejected-stale")
			return
		}
		if session == handoff.Session {
			t.Fatal("the next process must log in afresh")
		}
		want := handoff.Recorded
		want.Status = "resume"
		unstarted := func() {
			t.Helper()
			var v frpingress.ManagedSTCPResult
			call("GET", path, nil, 200, &v)
			if v != want {
				t.Fatal("unexpected authorization, receipt or scope before approval")
			}
			// Mere visibility of the recorded disposition must not start
			// the helper. No outbound connection or synthetic login attempt.
			l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(ports[0])))
			if err != nil {
				t.Fatal("relay port in use before approval", err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			for _, names := range peerNames {
				for _, name := range names {
					var current server.FRPVisitorView
					call("GET", "/api/frp-peer/"+name, nil, 200, &current)
					if current.State != "stopped" {
						t.Fatal("saved client was auto-started or lost", name)
					}
				}
			}
		}
		unstarted()
		var review, done frpingress.ManagedSTCPResult
		call("POST", path, map[string]any{"action": "start"}, 200, &review)
		if review.Status != "preview" || review.Preview == "" {
			t.Fatal("new confirmation missing")
		}
		token := review.Preview
		review.Status, review.Preview = "resume", ""
		if review != want {
			t.Fatal("wrong retirement scope under review")
		}
		unstarted()
		call("POST", path, map[string]any{"action": "start", "confirm": true, "preview": token}, 200, &done)
		want.Status = "bound"
		if done != want {
			t.Fatal("resume did not bind exactly the recorded scope")
		}
		// Start the saved local clients, including both A roles. A's
		// visitor must actually accept a payload; a missing listener is
		// not evidence that the helper excluded the retired service.
		for j := range 2 {
			for i := range 2 {
				target, visitor := ports[3+i], 0
				if j == 1 {
					target, visitor = 0, ports[1+i]
				}
				route := "/api/frp-peer/" + peerNames[i][j]
				var v, started server.FRPVisitorView
				call("GET", route, nil, 200, &v)
				if v.State != "stopped" || v.ServiceName != [2]string{"app-a", "app-b"}[i] ||
					v.NamedTLSHost != "" || v.RelayIP != "127.0.0.1" || v.RelayPort != ports[0] ||
					v.TargetPort != target || v.VisitorPort != visitor || v.Revision == "" {
					t.Fatal("saved role is not the original loopback fixture", i, j)
				}
				call("POST", route, server.FRPVisitorCommand{Action: "start", Revision: v.Revision, Confirm: true}, 200, &started)
				if started.State != "running" && started.State != "starting" {
					t.Fatal("saved role was not dispatched", i, j)
				}
			}
		}
		b3, id3 := wait(1, "b-cold")
		defer b3.Close()
		if !strings.HasPrefix(id3, "b-") || id3 == handoff.OldB || id3 == handoff.FreshB {
			t.Fatal("cold B did not create a new stream")
		}
		noA()
		if id, err := echo(b3, "b-still-live"); err != nil || id != id3 {
			t.Fatal("cold B lost its stream")
		}
		var final frpingress.ManagedSTCPResult
		call("GET", path, nil, 200, &final)
		if final != handoff.Recorded {
			t.Fatal("retirement changed or old receipt replayed")
		}
		_ = b3.Close()
		closeClients()
		stop()
		gateway.Close()
		fmt.Println("cold-owner-checked-v2")
		return
	}

	var aAccepted, bAccepted atomic.Uint64
	var lis [5]net.Listener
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
				} else {
					bAccepted.Add(1)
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
	call, closeOwner := open(true)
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
	var stale [32]byte
	if cold {
		stale = readOwnedLedger(t, dir, 1)
	}
	command("start", "bound", 1)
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
	t.Logf("ordinary managed A=%s closed, no new A backend, B-original=%s B-fresh=%s, matching owner receipt v%d", aid, bid, id2, view.Version)
	if !cold {
		return
	}
	// The trust anchor is the original process's completed transaction.
	// No recovery-side file, helper output or stored login supplies it.
	witness := readOwnedLedger(t, dir, 2)
	_ = aa.Close()
	_ = bb.Close()
	_ = b2.Close()
	closeClients()
	closeOwner()
	gateway.Close()
	if stoppedOwnedLedger(t, dir) != witness {
		t.Fatal("original completed record changed during shutdown")
	}
	oldB := bAccepted.Load()
	if witness == stale {
		t.Fatal("enrollment record did not advance")
	}
	reopen := func(ledger [32]byte, checkStale bool, marker string) {
		t.Helper()
		payload, err := json.Marshal(ordinaryOwnerHandoff{
			Recorded: view, Ports: ports, Session: session, Ledger: ledger, CheckStale: checkStale,
			OldB: bid, FreshB: id2,
		})
		if err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(ctx, exe, "-test.run=^TestOrdinaryManagedSTCPOwnedColdOwner$", "-test.timeout=65s",
			"--frp-managed-stcp-dir="+dir, "--frp-managed-stcp-sha256="+stored.Digest,
			"--frp-managed-stcp-resume-sha256="+hex.EncodeToString(ledger[:]))
		child.Dir = work
		child.Env = []string{
			"HAPPY_ORDINARY_OWNED_LOOPBACK_APPROVED=1", "HAPPY_ORDINARY_OWNED_COLD_APPROVED=1",
			"HAPPY_ORDINARY_COLD_CHILD=1", "HAPPY_ORDINARY_FRPC=" + frpc,
			"HAPPY_ORDINARY_REVIEWED_HELPER_SHA256=" + pin, "TMPDIR=" + work, "HOME=" + work,
		}
		child.Stdin = bytes.NewReader(payload)
		child.WaitDelay = 3 * time.Second
		output, err := child.Output()
		if err != nil || bytes.Count(output, []byte(marker+"\n")) != 1 {
			t.Fatalf("cold owner proof failed or skipped: %v", err)
		}
	}
	reopen(witness, false, "cold-owner-checked-v2")
	if stoppedOwnedLedger(t, dir) != witness {
		t.Fatal("cold owner changed the original ledger")
	}
	// A generic unpinned reopen can also show resume on a v2 record.
	// Prove that the actual command path enforces the supplied pin by
	// presenting the original enrollment digest without changing any file.
	reopen(stale, true, "cold-owner-rejected-stale")
	if aAccepted.Load() != oldA || bAccepted.Load() <= oldB || stoppedOwnedLedger(t, dir) != witness {
		t.Fatal("unexpected target traffic or changed ledger across cold resume")
	}
	t.Log("new owner process: fresh review and B traffic, no A backend, original v2 ledger, no old receipt")
}

type ordinaryOwnerHandoff struct {
	Recorded   frpingress.ManagedSTCPResult
	Ports      [5]int
	Session    [32]byte
	Ledger     [32]byte
	OldB       string
	FreshB     string
	CheckStale bool
}

func receiveOrdinaryOwnerHandoff(t *testing.T, exe, dir string) ordinaryOwnerHandoff {
	t.Helper()
	parent, err := os.Stat(fmt.Sprintf("/proc/%d/exe", os.Getppid()))
	self, selfErr := os.Stat(exe)
	stdin, pipeErr := os.Stdin.Stat()
	if err != nil || selfErr != nil || !os.SameFile(parent, self) || pipeErr != nil || stdin.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("cold fixture requires this test executable as its live pipe parent")
	}
	var h ordinaryOwnerHandoff
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil || len(raw) >= 4096 || json.Unmarshal(raw, &h) != nil ||
		h.Session == ([32]byte{}) || h.Ledger == ([32]byte{}) || h.OldB == "" || h.FreshB == "" ||
		h.Recorded.Status != "recorded" || h.Recorded.Version != 2 || h.Recorded.Receipt != nil ||
		h.Recorded.Service != "app-a" || h.Recorded.OtherService != "app-b" || h.Recorded.Preview != "" ||
		h.Recorded.Port != h.Ports[0] || *managedSTCPRoot != dir || *managedSTCPPreparePins != "" ||
		*managedSTCPPin != h.Recorded.Digest || managedSTCPResumePin != hex.EncodeToString(h.Ledger[:]) {
		t.Fatal("cold process did not receive the exact reviewed flags and retired scope")
	}
	seen := make(map[int]bool)
	for _, port := range h.Ports {
		if port < 1024 || port > 65535 || seen[port] {
			t.Fatal("invalid test endpoint")
		}
		seen[port] = true
	}
	return h
}

func readOwnedLedger(t *testing.T, dir string, version uint64) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "frp-ordinary-stcp-retirement-v1.json"))
	var record struct {
		Format  int
		Version uint64
		Retired []string
	}
	if err != nil || json.Unmarshal(raw, &record) != nil || record.Format != 1 ||
		record.Version != version || len(record.Retired) != 2 || record.Retired[1] != "" ||
		(version == 1 && record.Retired[0] != "") || (version == 2 && len(record.Retired[0]) != 64) {
		t.Fatal("wrong original enrollment or sole A retirement")
	}
	return sha256.Sum256(raw)
}

func stoppedOwnedLedger(t *testing.T, dir string) [32]byte {
	t.Helper()
	lock, err := os.Open(filepath.Join(dir, "frp-ordinary-stcp-retirement-v1.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		t.Fatal("prior helper still owns the ledger")
	}
	if _, err := os.Lstat(filepath.Join(dir, "frp-ordinary-stcp-retirement-v1.pending")); !os.IsNotExist(err) {
		t.Fatal("unfinished retirement")
	}
	return readOwnedLedger(t, dir, 2)
}
