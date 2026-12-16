//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
)

// Retain only predefined indicators; no stock output, paths, environment,
// certificate material or tokens are ever written to the host test log.
type ownedOrdinaryStockTrace struct {
	mu   sync.Mutex
	next [len(ownedOrdinaryStockIndicators)]int
	seen uint16
}

var ownedOrdinaryStockIndicators = [...]struct{ fragment, kind string }{
	{"start proxy success", "proxy_registered"},
	{"new proxy success", "proxy_registered"},
	{"login to server success", "control_authenticated"},
	{"x509:", "tls_certificate_rejected"},
	{"tls:", "tls_handshake_error"},
	{"authentication failed", "authentication_rejected"},
	{"token in login doesn't match", "authentication_rejected"},
	{"connection refused", "connection_refused"},
	{"address already in use", "address_in_use"},
	{"port not allowed", "port_not_allowed"},
	{"not allowed", "admission_rejected"},
	{"invalid", "invalid_stock_input"},
	{"error", "stock_error"},
}

var ownedOrdinaryStockPrefixes = func() [len(ownedOrdinaryStockIndicators)][64]int {
	var prefixes [len(ownedOrdinaryStockIndicators)][64]int
	for i, marker := range ownedOrdinaryStockIndicators {
		for at, matched := 1, 0; at < len(marker.fragment); at++ {
			for matched > 0 && marker.fragment[at] != marker.fragment[matched] {
				matched = prefixes[i][matched-1]
			}
			if marker.fragment[at] == marker.fragment[matched] {
				matched++
			}
			prefixes[i][at] = matched
		}
	}
	return prefixes
}()

func (s *ownedOrdinaryStockTrace) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Track only positions in fixed patterns; no raw log bytes are retained,
	// even when stock or os/exec splits a diagnostic across writes.
	for _, b := range p {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		for i, marker := range ownedOrdinaryStockIndicators {
			n := s.next[i]
			for n > 0 && marker.fragment[n] != b {
				n = ownedOrdinaryStockPrefixes[i][n-1]
			}
			if marker.fragment[n] == b {
				n++
			}
			if n == len(marker.fragment) {
				s.seen |= 1 << i
				n = ownedOrdinaryStockPrefixes[i][n-1]
			}
			s.next[i] = n
		}
	}
	return len(p), nil
}

func (s *ownedOrdinaryStockTrace) summary() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for i, marker := range ownedOrdinaryStockIndicators {
		if s.seen&(1<<i) != 0 {
			out = append(out, marker.kind)
		}
	}
	return out
}

type ownedOrdinaryLauncherWriter struct {
	io.Writer
	trace *ownedOrdinaryStockTrace
}

func (w ownedOrdinaryLauncherWriter) ownedStockDiagnosticWriter() io.Writer { return w.trace }

func ownedOrdinaryLauncherFailure(err error) string {
	switch {
	case err == nil:
		return "clean_exit"
	case errors.Is(err, errFRPPeerUsage):
		return "arguments_rejected"
	case errors.Is(err, errFRPPeerMaterial):
		return "material_rejected"
	case errors.Is(err, errFRPPeerMaterialRevoked):
		return "material_revoked"
	case errors.Is(err, errFRPPeerManagedCanceled):
		return "local_cancel"
	}
	switch err.Error() {
	case "frp_peer_private_runtime_unavailable":
		return "private_runtime_unavailable"
	case "frp_peer_start_failed":
		return "process_start_failed"
	case "frp_peer_stopped_unexpectedly", "frp_peer_exited_unexpectedly":
		return "process_exited"
	default:
		return "other_launcher_failure"
	}
}

// Isolated Linux acceptance for the actual managed TCP launcher, not the
// injectable fake worker in controller tests. Never defaults to installed or
// externally running frp processes.
func TestOrdinaryTCPActualStockOwnedHostStopsOnlyA(t *testing.T) {
	if os.Getenv("HAPPY_OWNED_ORDINARY_TCP_LOOPBACK") != "1" {
		t.Skip("explicit isolated stock ordinary TCP loopback approval required")
	}
	frpc, frps := os.Getenv("HAPPY_OWNED_ORDINARY_TCP_FRPC"), os.Getenv("HAPPY_OWNED_ORDINARY_TCP_FRPS")
	pinnedNamedHostBinary(t, frpc, hostFRPCSHA)
	pinnedNamedHostBinary(t, frps, hostFRPSSHA)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	folder := t.TempDir()
	listener := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	port := func(l *net.TCPListener) int { return l.Addr().(*net.TCPAddr).Port }
	relay, aPublic, bPublic, aBackend, bBackend := listener(), listener(), listener(), listener(), listener()
	control, aRelay, bRelay := port(relay), port(aPublic), port(bPublic)
	aTarget, bTarget := port(aBackend), port(bBackend)
	_ = relay.Close()
	for _, l := range []*net.TCPListener{aBackend, bBackend} {
		go func() {
			for {
				conn, err := l.AcceptTCP()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
					r := bufio.NewReader(conn)
					for {
						line, e := r.ReadString('\n')
						if e != nil {
							return
						}
						if _, e = io.WriteString(conn, line); e != nil {
							return
						}
					}
				}()
			}
		}()
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	creds := hostNamedProfiles(t, "owned-fixture.test", control, control, aTarget, bTarget, hex.EncodeToString(token[:]), strings.Repeat("a", 64))
	putMaterial := func(name string, profile server.FRPVisitorProfile) string {
		t.Helper()
		dest := filepath.Join(folder, name)
		if err := os.Mkdir(dest, 0700); err != nil {
			t.Fatal(err)
		}
		material := visitorMaterial(profile)
		defer clearVisitorMaterial(material)
		for _, key := range []string{"ca.pem", "role-cert.pem", "role-key.pem", "token"} {
			if err := os.WriteFile(filepath.Join(dest, key), material[key], 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dest
	}
	relayDir := putMaterial("relay", creds[0])
	config := fmt.Sprintf(`bindAddr = "127.0.0.1"
bindPort = %d
proxyBindAddr = "127.0.0.1"
allowPorts = [{single=%d}, {single=%d}]
maxPortsPerClient = 1
transport.tls.force = true
`, control, aRelay, bRelay) + frpPeerShared(frpPeer{standardLink: true})
	if err := os.WriteFile(filepath.Join(relayDir, "frps.toml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	stockRelay := exec.CommandContext(ctx, frps, "-c", "frps.toml")
	stockRelay.Dir = relayDir
	stockRelay.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	var relayTrace ownedOrdinaryStockTrace
	stockRelay.Stdout, stockRelay.Stderr = &relayTrace, &relayTrace
	if err := stockRelay.Start(); err != nil {
		t.Fatal("owned relay process_start_failed")
	}
	relayExited := make(chan struct{})
	go func() {
		_ = stockRelay.Wait()
		close(relayExited)
	}()
	defer func() {
		_ = stockRelay.Process.Kill()
		<-relayExited
	}()
	// A listening socket must belong to the exact test child. A stale process
	// on the released fixture port cannot satisfy this precondition. Do not
	// spend the connector's short traffic window on stock login backoff.
	ready := false
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until) && ctx.Err() == nil; {
		select {
		case <-relayExited:
			t.Fatal("owned relay exited before its listener", relayTrace.summary())
		default:
		}
		if managedFRPReadiness(ctx, stockRelay.Process.Pid, control, "") == "listener-bound" {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("owned relay exact listener was not observed", relayTrace.summary())
	}
	p := ordinaryTCPProfile{Version: 1, Namespace: "owned-host-fixture", ControlPort: control, Services: []ordinaryTCPService{
		{ID: "alpha", RelayPort: aRelay, TargetPort: aTarget, Credentials: putMaterial("alpha", creds[1])},
		{ID: "beta", RelayPort: bRelay, TargetPort: bTarget, Credentials: putMaterial("beta", creds[2])},
	}}
	workerExit := map[string]chan string{}
	workerTrace := map[string]*ownedOrdinaryStockTrace{}
	for _, svc := range p.Services {
		workerExit[svc.ID] = make(chan string, 1)
		workerTrace[svc.ID] = &ownedOrdinaryStockTrace{}
		material, err := core.ReadFRPPeerMaterial(svc.Credentials, false)
		if err != nil {
			t.Fatal("owned credentials private_read_rejected", svc.ID)
		}
		err = validateFRPPeerMaterial(frpPeer{role: "connector", mode: "tcp"}, material, time.Now())
		clearVisitorMaterial(material)
		if err != nil {
			t.Fatal("owned credentials client_certificate_rejected", svc.ID)
		}
	}
	m, err := newOrdinaryTCPManager(ctx, &p, func(ctx context.Context, svc ordinaryTCPService, out io.Writer) error {
		err := runOrdinaryTCPChild(ctx, p, svc, frpc, hostFRPCSHA, ownedOrdinaryLauncherWriter{out, workerTrace[svc.ID]})
		workerExit[svc.ID] <- ownedOrdinaryLauncherFailure(err)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	m.observe = observeOrdinaryTCPRefusal
	// Use the real owner HTTPS routes attached to these exact stock workers.
	const apiPath = "/api/frp-peer/ordinary-tcp"
	tlsHTTP := httptest.NewUnstartedServer(nil)
	defer tlsHTTP.Close()
	managementAddr := tlsHTTP.Listener.Addr().(*net.TCPAddr)
	if !managementAddr.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatal("owned HTTPS fixture requires IPv4 loopback")
	}
	origin := "https://" + managementAddr.String()
	router := newNamedHTTPAttestedServerAt(t, origin)
	router.ConfigureOrdinaryFRPTCP(m)
	tlsHTTP.Config.Handler = router
	tlsHTTP.StartTLS()
	client := tlsHTTP.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("owned HTTPS fixture refuses redirects")
	}
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal("owned HTTPS fixture cookie setup failed")
	}
	call := func(method, path string, request any, want int, out any) {
		t.Helper()
		var raw []byte
		var err error
		if request != nil {
			raw, err = json.Marshal(request)
			if err != nil {
				t.Fatal("owned HTTPS request encoding failed")
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal("owned HTTPS request creation failed")
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal("owned HTTPS request failed", method, path)
		}
		defer res.Body.Close()
		if res.TLS == nil || res.StatusCode != want {
			t.Fatalf("owned HTTPS %s %s: expected %d, got %d", method, path, want, res.StatusCode)
		}
		if out == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
		} else if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(out) != nil {
			t.Fatal("owned HTTPS response decode failed", method, path)
		}
	}
	call(http.MethodGet, apiPath, nil, http.StatusForbidden, nil)
	call(http.MethodGet, "/api/auth/mode", nil, http.StatusOK, nil)
	call(http.MethodPost, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic named relay fixture password"}, http.StatusOK, nil)
	var stamps struct{ OwnerStamp, SessionStamp string }
	call(http.MethodGet, "/api/state", nil, http.StatusOK, &stamps)
	if stamps.OwnerStamp == "" || stamps.SessionStamp == "" {
		t.Fatal("owned HTTPS fixture lacks the enrolled owner's current authority")
	}
	client.Transport = hostNamedStampTransport{client.Transport, stamps.OwnerStamp, stamps.SessionStamp}
	view := func(id string) server.OrdinaryTCPView {
		t.Helper()
		var rows []server.OrdinaryTCPView
		call(http.MethodGet, apiPath, nil, http.StatusOK, &rows)
		for _, row := range rows {
			if row.ID == id {
				if row.StoppedFromRevision != "" || row.ActionPlan != "" || row.RelayPortObservation != "" {
					t.Fatal("read-only status borrowed a mutation receipt")
				}
				return row
			}
		}
		t.Fatal("owned HTTPS response lacks selected service", id)
		return server.OrdinaryTCPView{}
	}
	prepare := func(id, action string) server.OrdinaryTCPCommand {
		t.Helper()
		r := view(id)
		c := server.OrdinaryTCPCommand{ID: id, Revision: r.Revision, Action: action}
		var plan server.OrdinaryTCPReview
		call(http.MethodPost, apiPath+"/preview", c, http.StatusOK, &plan)
		if plan.ID != r.ID || plan.Revision != r.Revision || plan.Action != action || plan.Plan == "" {
			t.Fatal("owner review is not bound to the selected service")
		}
		c.Plan, c.Confirm = plan.Plan, true
		return c
	}
	// The test HTTPS listener and authenticated control connection must already
	// be allocated before making these distinct fixture ports available to stock frps.
	_ = aPublic.Close()
	_ = bPublic.Close()
	for _, svc := range p.Services {
		c := prepare(svc.ID, "start")
		var started server.OrdinaryTCPView
		call(http.MethodPost, apiPath, c, http.StatusOK, &started)
		if started.ID != c.ID || started.State != "starting" || started.Revision == c.Revision || started.ActionPlan != c.Plan {
			t.Fatal("owner start receipt is not bound to the selected worker")
		}
	}
	address := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	exchange := func(c net.Conn, text string) error {
		_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		if _, e := io.WriteString(c, text+"\n"); e != nil {
			return e
		}
		reply, e := bufio.NewReader(c).ReadString('\n')
		if e != nil || reply != text+"\n" {
			return fmt.Errorf("owned echo did not return: %q %v", reply, e)
		}
		return nil
	}
	fresh := func(id string, port int, payload string) net.Conn {
		t.Helper()
		last := "not_attempted"
		abort := func(code string) {
			t.Helper()
			t.Fatalf("owned TCP stream %s: %s; read=%s worker=%v relay=%v", id, code, last, workerTrace[id].summary(), relayTrace.summary())
		}
		for until := time.Now().Add(7 * time.Second); time.Now().Before(until) && ctx.Err() == nil; {
			select {
			case <-relayExited:
				abort("relay_exited")
			case reason := <-workerExit[id]:
				abort(reason)
			default:
			}
			c, err := net.DialTimeout("tcp4", address(port), 100*time.Millisecond)
			if err == nil {
				if exchange(c, payload) == nil {
					t.Cleanup(func() { _ = c.Close() })
					return c
				}
				_ = c.Close()
				last = "echo_failed"
			} else if errors.Is(err, syscall.ECONNREFUSED) {
				last = "listener_refused"
			} else {
				last = "dial_failed"
			}
			time.Sleep(25 * time.Millisecond)
		}
		abort("startup_deadline")
		return nil
	}
	a, b := fresh("alpha", aRelay, "old-a-before-stop"), fresh("beta", bRelay, "old-b-before-stop")
	previousB := view("beta")
	c := prepare("alpha", "stop")
	wrong := c
	wrong.ID, wrong.Revision = previousB.ID, previousB.Revision
	call(http.MethodPost, apiPath, wrong, http.StatusConflict, nil)
	if err := exchange(b, "same-old-b-after-wrong-plan"); err != nil {
		t.Fatal("wrong-service plan affected B", err)
	}
	var receipt server.OrdinaryTCPView
	call(http.MethodPost, apiPath, c, http.StatusOK, &receipt)
	if receipt.State != "stopped" || receipt.ID != c.ID || receipt.ActionPlan != c.Plan || receipt.StoppedFromRevision != c.Revision || receipt.Revision == c.Revision {
		t.Fatal("exact A process exit missing")
	}
	if after := view("alpha"); after.State != "stopped" || after.Revision != receipt.Revision {
		t.Fatal("subsequent HTTPS status did not read back A's stopped generation")
	}
	_ = a.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
	var byteRead [1]byte
	if n, err := a.Read(byteRead[:]); n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		t.Fatal("A's original stream did not close", n, err)
	}
	for until := time.Now().Add(2 * time.Second); ; {
		probe, err := net.DialTimeout("tcp4", address(aRelay), 100*time.Millisecond)
		if err != nil && errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		if probe != nil {
			_ = probe.Close()
		}
		if time.Now().After(until) {
			t.Fatal("relay still accepted a new A stream", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if e := exchange(b, "same-old-b-after-stop"); e != nil {
		t.Fatal(e)
	}
	_ = fresh("beta", bRelay, "new-b-after-stop").Close()
	if view("beta") != previousB || stockRelay.Process.Signal(syscall.Signal(0)) != nil {
		t.Fatal("B or the original relay restarted")
	}
	call(http.MethodPost, apiPath, c, http.StatusConflict, nil)
	if err := exchange(b, "same-old-b-after-replay"); err != nil {
		t.Fatal("replay affected the original B stream", err)
	}
}
