//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	t.Run("legacy_profile", func(t *testing.T) { runOrdinaryTCPActualOwnerHost(t, false, false) })
	t.Run("editable_profile", func(t *testing.T) { runOrdinaryTCPActualOwnerHost(t, true, false) })
	t.Run("pinned_pair_material_withdrawal", func(t *testing.T) { runOrdinaryTCPActualOwnerHost(t, true, true) })
}

func TestOrdinaryTCPPublicLoopbackRelayCLI(t *testing.T) {
	if os.Getenv("HAPPY_OWNED_ORDINARY_TCP_LOOPBACK") != "1" {
		t.Skip("explicit isolated stock ordinary TCP loopback approval required")
	}
	runOrdinaryTCPActualOwnerHostWithRelay(t, true, false, true)
}

func runOrdinaryTCPActualOwnerHost(t *testing.T, editing, pinned bool) {
	t.Helper()
	runOrdinaryTCPActualOwnerHostWithRelay(t, editing, pinned, false)
}

func runOrdinaryTCPActualOwnerHostWithRelay(t *testing.T, editing, pinned, publicCLI bool) {
	t.Helper()
	frpc, frps := os.Getenv("HAPPY_OWNED_ORDINARY_TCP_FRPC"), os.Getenv("HAPPY_OWNED_ORDINARY_TCP_FRPS")
	pinnedNamedHostBinary(t, frpc, hostFRPCSHA)
	pinnedNamedHostBinary(t, frps, hostFRPSSHA)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	folder := t.TempDir()
	if err := os.Chmod(folder, 0700); err != nil {
		t.Fatal("cannot make the owned provisioning directory private")
	}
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
	var relayTrace ownedOrdinaryStockTrace
	var relayPID atomic.Int64
	relayExited := make(chan struct{})
	if publicCLI {
		relayCtx, stop := context.WithCancel(ctx)
		defer func() {
			stop()
			<-relayExited
		}()
		args := []string{
			"--role=relay", "--mode=tcp", "--binary=" + frps, "--sha256=" + hostFRPSSHA,
			"--control-ip=127.0.0.1", fmt.Sprintf("--control-port=%d", control),
			fmt.Sprintf("--relay-ports=%d,%d", aRelay, bRelay), "--credentials=" + relayDir,
			"--link-health=standard",
		}
		go func() {
			defer close(relayExited)
			// The observer only records the actual stock child PID to prove
			// listener ownership; no binary, port, or custody check is skipped.
			if err := runFRPPeerObserved(relayCtx, args, io.Discard, "", "", "", frpNamedGrants{}, func(_ context.Context, pid int) {
				relayPID.Store(int64(pid))
			}); err != nil && relayCtx.Err() == nil {
				t.Error("owned loopback relay CLI exited", ownedOrdinaryLauncherFailure(err))
			}
		}()
	} else {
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
		stockRelay.Stdout, stockRelay.Stderr = &relayTrace, &relayTrace
		if err := stockRelay.Start(); err != nil {
			t.Fatal("owned relay process_start_failed")
		}
		relayPID.Store(int64(stockRelay.Process.Pid))
		go func() {
			_ = stockRelay.Wait()
			close(relayExited)
		}()
		defer func() {
			_ = stockRelay.Process.Kill()
			<-relayExited
		}()
	}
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
		if pid := int(relayPID.Load()); pid > 0 && managedFRPReadiness(ctx, pid, control, "") == "listener-bound" {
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
	if editing {
		p.Version = 2
	}
	workerExit := map[string]chan string{}
	for _, svc := range p.Services {
		workerExit[svc.ID] = make(chan string, 1)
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
	launcher := func(ctx context.Context, svc ordinaryTCPService, out io.Writer) error {
		err := runOrdinaryTCPChild(ctx, p, svc, frpc, hostFRPCSHA, out)
		workerExit[svc.ID] <- ownedOrdinaryLauncherFailure(err)
		return err
	}
	openManager := func(data, manifest string, launch func(context.Context, ordinaryTCPService, io.Writer) error) *ordinaryTCPManager {
		t.Helper()
		expected, err := json.Marshal(p)
		if err != nil {
			t.Fatal("cannot bind fixture profile")
		}
		digest := sha256.Sum256(expected)
		read := func() (ordinaryTCPProfile, error) {
			raw, err := core.ReadFormalContainerProfileInput(manifest)
			if err != nil {
				return ordinaryTCPProfile{}, err
			}
			defer clear(raw)
			if pinned && sha256.Sum256(raw) != digest {
				return ordinaryTCPProfile{}, errOrdinaryHostGrant
			}
			return parseOrdinaryTCPProfile(raw, nil)
		}
		got, err := read()
		if err != nil || got.Version != 2 {
			t.Fatal("v2 fixture authority rejected", err)
		}
		manager, ports, err := openVerifiedOrdinaryTCPManager(ctx, data, got, pinned, read, launch)
		if err != nil {
			t.Fatal("v2 fixture selection worker unavailable", err)
		}
		if !slices.Equal(ports, []int{control, aRelay, aTarget, bRelay, bTarget}) {
			t.Fatal("a pair dropped its reserved ports")
		}
		return manager
	}
	data, manifest := filepath.Join(folder, "happy-data"), filepath.Join(folder, "approved-ordinary-tcp.json")
	var m *ordinaryTCPManager
	if editing {
		if err := os.Mkdir(data, 0700); err != nil {
			t.Fatal("owned application data unavailable", err)
		}
		raw, err := json.Marshal(p)
		if err != nil || os.WriteFile(manifest, raw, 0600) != nil {
			t.Fatal("cannot create owned v2 provisioning fixture")
		}
		m = openManager(data, manifest, launcher)
	} else {
		var err error
		m, err = newOrdinaryTCPManager(ctx, &p, launcher)
		if err != nil {
			t.Fatal(err)
		}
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
	var routerLock sync.Mutex // The restarted controller replaces the handler only between requests.
	tlsHTTP.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routerLock.Lock()
		defer routerLock.Unlock()
		router.ServeHTTP(w, r)
	})
	tlsHTTP.StartTLS()
	client := tlsHTTP.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("owned HTTPS fixture refuses redirects")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("owned HTTPS fixture cookie setup failed")
	}
	client.Jar = jar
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
	if pinned {
		configPath := apiPath + "/config"
		var before server.OrdinaryTCPConfigView
		call(http.MethodGet, configPath, nil, http.StatusOK, &before)
		cmd := server.OrdinaryTCPConfigCommand{ID: "alpha", Grant: "alpha", Label: "Owned alpha", Action: "edit", Revision: before.Revision}
		var review server.OrdinaryTCPConfigPlan
		call(http.MethodPost, configPath+"/preview", cmd, http.StatusOK, &review)
		cmd.Plan, cmd.Confirm = review.Plan, true
		var saved server.OrdinaryTCPConfigReceipt
		call(http.MethodPost, configPath, cmd, http.StatusOK, &saved)
		if len(saved.View.Rows) != 2 || saved.Applied != review.Plan || view("alpha").Label != "Owned alpha" {
			t.Fatal("exact A selection was not durably saved with B")
		}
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
			t.Fatalf("owned TCP stream %s: %s; read=%s relay=%v", id, code, last, relayTrace.summary())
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
	if pinned {
		alpha := p.Services[0]
		material, err := core.ReadFRPPeerMaterial(alpha.Credentials, false)
		if err != nil {
			t.Fatal("cannot hold exact owned A material before withdrawal")
		}
		defer clearVisitorMaterial(material)
		tokenPath := filepath.Join(alpha.Credentials, "token")
		if err := os.Remove(tokenPath); err != nil {
			t.Fatal("cannot withdraw owned A material")
		}
		select {
		case reason := <-workerExit["alpha"]:
			if reason != "material_revoked" {
				t.Fatal("A did not exit for its own withdrawn material", reason)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("A did not exit after withdrawal")
		}
		for until := time.Now().Add(700 * time.Millisecond); view("alpha").State != "revoked"; time.Sleep(20 * time.Millisecond) {
			if !time.Now().Before(until) {
				t.Fatal("owner cannot see A material withdrawal")
			}
		}
		_ = a.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
		var one [1]byte
		if n, err := a.Read(one[:]); n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
			t.Fatal("A's original stream did not close", n, err)
		}
		if err := exchange(b, "same-original-b-after-a-withdrawal"); err != nil || view("beta") != previousB {
			t.Fatal("withdrawing A disturbed B", err)
		}
		_ = fresh("beta", bRelay, "new-b-after-a-withdrawal").Close()
		call(http.MethodPost, apiPath+"/preview", server.OrdinaryTCPCommand{ID: "alpha", Revision: view("alpha").Revision, Action: "start"}, http.StatusConflict, nil)
		if legacy, _, err := openVerifiedOrdinaryTCPManager(ctx, data, p, false, nil, launcher); !errors.Is(err, errOrdinaryTCPProfile) {
			if legacy != nil {
				legacy.close()
			}
			t.Fatal("legacy explicit profile no longer rejects incomplete material")
		}
		m.close()
		select {
		case <-workerExit["beta"]:
		default:
			t.Fatal("original B connector did not exit on full process close")
		}
		reopened := openManager(data, manifest, launcher)
		defer reopened.close()
		routerLock.Lock()
		router.ConfigureOrdinaryFRPTCP(reopened)
		routerLock.Unlock()
		if a := view("alpha"); a.State != "revoked" || a.Label != "Owned alpha" || view("beta").State != "stopped" {
			t.Fatal("restart did not isolate unavailable A from stopped B")
		}
		refused := func(port int) {
			t.Helper()
			for until := time.Now().Add(2 * time.Second); ; {
				peer, err := net.DialTimeout("tcp4", address(port), 100*time.Millisecond)
				if err != nil && errors.Is(err, syscall.ECONNREFUSED) {
					return
				}
				if peer != nil {
					_ = peer.Close()
				}
				if time.Now().After(until) {
					t.Fatal("an unstarted pair accepted traffic or could not be observed")
				}
				time.Sleep(25 * time.Millisecond)
			}
		}
		refused(aRelay)
		refused(bRelay)
		call(http.MethodPost, apiPath+"/preview", server.OrdinaryTCPCommand{ID: "alpha", Revision: view("alpha").Revision, Action: "start"}, http.StatusConflict, nil)
		call(http.MethodPost, apiPath, prepare("beta", "start"), http.StatusOK, nil)
		reopenedB := fresh("beta", bRelay, "explicit-b-after-restart")
		refused(aRelay)

		if err := os.WriteFile(tokenPath, material["token"], 0600); err != nil {
			t.Fatal("cannot restore exact owned A material")
		}
		refused(aRelay)
		call(http.MethodPost, apiPath, prepare("alpha", "start"), http.StatusOK, nil)
		_ = fresh("alpha", aRelay, "explicit-a-after-own-material-recovery").Close()
		if err := exchange(reopenedB, "same-reopened-b-after-explicit-a"); err != nil {
			t.Fatal("explicit A restart disturbed B", err)
		}
		return
	}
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
	if view("beta") != previousB || syscall.Kill(int(relayPID.Load()), 0) != nil {
		t.Fatal("B or the original relay restarted")
	}
	call(http.MethodPost, apiPath, c, http.StatusConflict, nil)
	if err := exchange(b, "same-old-b-after-replay"); err != nil {
		t.Fatal("replay affected the original B stream", err)
	}
	if !editing {
		return
	}
	configPath := apiPath + "/config"
	configured := func() server.OrdinaryTCPConfigView {
		t.Helper()
		var v server.OrdinaryTCPConfigView
		call(http.MethodGet, configPath, nil, http.StatusOK, &v)
		if !v.Available || v.Blocked || v.Revision == "" {
			t.Fatal("current owner config inventory unavailable")
		}
		return v
	}
	save := func(before server.OrdinaryTCPConfigView, action, id, grant, label string) server.OrdinaryTCPConfigView {
		t.Helper()
		c := server.OrdinaryTCPConfigCommand{ID: id, Grant: grant, Label: label, Action: action, Revision: before.Revision}
		var plan server.OrdinaryTCPConfigPlan
		call(http.MethodPost, configPath+"/preview", c, http.StatusOK, &plan)
		if plan.Plan == "" || plan.Action != c.Action || plan.ID != c.ID || plan.Grant != c.Grant || plan.Label != c.Label || plan.Revision != c.Revision {
			t.Fatal("configuration plan does not match approved tuple")
		}
		c.Plan, c.Confirm = plan.Plan, true
		var out server.OrdinaryTCPConfigReceipt
		call(http.MethodPost, configPath, c, http.StatusOK, &out)
		if out.Applied != c.Plan || out.View.Revision == before.Revision {
			t.Fatal("configuration receipt has no new durable generation")
		}
		call(http.MethodPost, configPath, c, http.StatusConflict, nil)
		if err := exchange(b, "same-original-b-after-"+action); err != nil || view("beta") != previousB {
			t.Fatal("stopped-side edit disturbed running B", err)
		}
		return out.View
	}
	base := configured()
	if len(base.Rows) != 2 || base.Rows[0].ID != "alpha" || base.Rows[0].Busy || base.Rows[1].ID != "beta" || !base.Rows[1].Busy {
		t.Fatal("initial v2 inventory does not reflect stopped A and running B")
	}
	call(http.MethodPost, configPath+"/preview", server.OrdinaryTCPConfigCommand{ID: "beta", Action: "remove", Revision: base.Revision}, http.StatusConflict, nil)
	edited := save(base, "edit", "alpha", "alpha", "Stopped A")
	if len(edited.Rows) != 2 || edited.Rows[0].Label != "Stopped A" || view("alpha").Label != "Stopped A" {
		t.Fatal("edited stopped service was not returned by status")
	}
	removed := save(edited, "remove", "alpha", "", "")
	if len(removed.Rows) != 1 || removed.Rows[0].ID != "beta" {
		t.Fatal("durable removal touched a sibling")
	}
	// Simulate the process boundary: no old controller can retain its
	// in-memory selection. Open from the same private data again.
	m.close()
	reopened := openManager(data, manifest, func(context.Context, ordinaryTCPService, io.Writer) error {
		t.Error("saved selection must not auto-start any worker")
		return errors.New("unexpected auto-start")
	})
	defer reopened.close()
	after := reopened.Views()
	if len(after) != 1 || after[0].ID != "beta" || after[0].State != "stopped" || after[0].RelayPort != bRelay || after[0].TargetPort != bTarget {
		t.Fatal("restart did not read exactly the saved stopped B configuration")
	}
	for _, port := range []int{aRelay, bRelay} {
		for until := time.Now().Add(700 * time.Millisecond); ; {
			probe, err := net.DialTimeout("tcp4", address(port), 100*time.Millisecond)
			if err != nil && errors.Is(err, syscall.ECONNREFUSED) {
				break
			}
			if probe != nil {
				_ = probe.Close()
			}
			if time.Now().After(until) {
				t.Fatal("a worker accepted streams after reopening stopped configuration")
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
}
