//go:build wol_browser

package server

// Owned qualification fixture only. Private pipe controls never become product
// HTTP routes, CLI options, environment adapter selectors, or saved configuration.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/wolwire"
)

const browserWOLInterface = "owned-synthetic-interface-abcdefghijklmnopqrstuvwxyz-0123456789"

type browserWOLAdapter struct {
	mu                           sync.Mutex
	receiver                     *net.UDPConn
	interfaces, prepares, writes int
	unknown, hold                bool
	release                      chan struct{}
	packets                      []map[string]string
	targets                      []wolwire.Target
}

func (a *browserWOLAdapter) Interfaces() (wolwire.InterfaceInventory, error) {
	a.mu.Lock()
	a.interfaces++
	a.mu.Unlock()
	return wolwire.InterfaceInventory{InterfaceCount: 1, AddressCount: 1, Addresses: []wolwire.InterfaceAddress{{Index: 7, Name: browserWOLInterface, SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Up: true, Broadcast: true}}, LocalIPv4: []string{"192.168.44.2"}}, nil
}
func (a *browserWOLAdapter) Prepare(ctx context.Context, target wolwire.Target, packet [102]byte) (wolwire.PreparedSender, error) {
	// The only logical destination this test adapter can map. No system adapter,
	// interface enumeration, DNS, LAN socket or non-loopback socket is constructed.
	if target.Config.MAC != "02:11:22:33:44:55" || target.Config.InterfaceName != browserWOLInterface || target.Config.SourceIPv4 != "192.168.44.2" || target.Config.SubnetCIDR != "192.168.44.0/24" || target.Config.Mode != "unicast" || target.Config.DestinationIPv4 != "192.168.44.3" || (target.Config.Port != 7 && target.Config.Port != 9) || target.InterfaceIndex != 7 || target.PayloadBytes != 102 || target.Datagrams != 1 {
		return nil, fmt.Errorf("wol_invalid")
	}
	expected := bytes.Repeat([]byte{0xff}, 6)
	for i := 0; i < 16; i++ {
		expected = append(expected, 2, 0x11, 0x22, 0x33, 0x44, 0x55)
	}
	if !bytes.Equal(packet[:], expected) {
		return nil, fmt.Errorf("wol_invalid")
	}
	a.mu.Lock()
	a.prepares++
	a.targets = append(a.targets, target)
	uncertain := a.unknown
	a.unknown = false
	gate := a.release
	hold := a.hold
	a.hold = false
	a.mu.Unlock()
	if hold {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, fmt.Errorf("wol_cancelled")
		}
	}
	conn, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, a.receiver.LocalAddr().(*net.UDPAddr))
	if e != nil {
		return nil, e
	}
	return &browserWOLSender{adapter: a, conn: conn, packet: packet, unknown: uncertain}, nil
}

type browserWOLSender struct {
	mu                    sync.Mutex
	adapter               *browserWOLAdapter
	conn                  *net.UDPConn
	packet                [102]byte
	unknown, done, closed bool
	closeError            error
	result                wolwire.SendResult
}

func (s *browserWOLSender) WriteOnce(deadline time.Time) wolwire.SendResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return s.result
	}
	s.done = true
	s.conn.SetWriteDeadline(deadline)
	s.adapter.mu.Lock()
	s.adapter.writes++
	s.adapter.mu.Unlock()
	n, e := s.conn.Write(s.packet[:])
	s.result = wolwire.SendResult{Disposition: wolwire.InvokedUncertain, Code: "wol_send_unknown"}
	if n == 102 && e == nil && !s.unknown {
		s.result = wolwire.SendResult{Disposition: wolwire.Accepted102}
	}
	return s.result
}
func (s *browserWOLSender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.done {
		s.done = true
		s.result = wolwire.SendResult{Disposition: wolwire.NotInvoked, Code: "wol_cancelled"}
	}
	if !s.closed {
		s.closed = true
		s.closeError = s.conn.Close()
	}
	return s.closeError
}

type browserWOLCommand struct {
	ID     int    `json:"id"`
	Action string `json:"action"`
	Mode   string `json:"mode"`
	Name   string `json:"name"`
}

func TestWOLBrowserFixture(t *testing.T) {
	if os.Getenv("HAPPY_WOL_BROWSER_FIXTURE") != "1" {
		t.Skip("owned browser driver only")
	}
	assets := os.Getenv("HAPPY_WOL_BROWSER_ASSETS")
	if assets == "" {
		t.Fatal("assets required")
	}
	pipe := os.NewFile(3, "owned-fixture-observations")
	if pipe == nil {
		t.Fatal("private pipe required")
	}
	defer pipe.Close()
	send := func(v any) {
		if e := json.NewEncoder(pipe).Encode(v); e != nil {
			t.Fatal(e)
		}
	}
	receiver, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	adapter := &browserWOLAdapter{receiver: receiver, packets: []map[string]string{}, targets: []wolwire.Target{}}
	receiverDone := make(chan struct{})
	go func() {
		defer close(receiverDone)
		for {
			b := make([]byte, 2048)
			n, from, e := receiver.ReadFromUDP(b)
			if e != nil {
				return
			}
			adapter.mu.Lock()
			adapter.packets = append(adapter.packets, map[string]string{"hex": hex.EncodeToString(b[:n]), "source": from.String(), "destination": receiver.LocalAddr().String(), "at": time.Now().UTC().Format(time.RFC3339Nano)})
			adapter.mu.Unlock()
		}
	}()
	defer func() { receiver.Close(); <-receiverDone }()
	management, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	_, port, _ := net.SplitHostPort(management.Addr().String())
	var managementPort int
	fmt.Sscan(port, &managementPort)
	path := filepath.Join(t.TempDir(), "state.json")
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Owned synthetic owner", Role: "owner"}, verifier)
	if e != nil {
		t.Fatal(e)
	}
	book, e = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "fixture-viewer", DisplayName: "Owned scoped viewer", Role: "viewer", Scoped: true, ServiceNames: []string{"new-profile"}}, Verifier: verifier})
	if e != nil {
		t.Fatal(e)
	}
	private, e := book.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(map[string]any{"schema": 3, "version": 0, "appliedVersion": 0, "writeBlocked": false, "services": []any{}, "snapshots": []any{}, "jobs": []any{}, "audit": []any{}, "runtime": map[string]string{}, "idempotencyKeys": map[string]string{}, "identity": json.RawMessage(private)})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e := core.OpenWithWOLAdapter(path, core.OpenOptions{ManagementHost: "127.0.0.1", ManagementPort: managementPort}, adapter)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "fixture-private-observer")
	if e != nil {
		t.Fatal(e)
	}
	// Mixed inherited TCP omitted-kind response is present in real /api/state.
	plan, e := g.Preview(p, core.Spec{Name: "legacy-disabled", Listen: "127.0.0.1:18442", Target: "127.0.0.1:18443"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "fixture-passive-legacy"); e != nil {
		t.Fatal(e)
	}
	actual := New(g, "unused-synthetic-bootstrap", management.Addr().String(), os.DirFS(assets))
	var mu sync.Mutex
	events := []map[string]any{}
	mode := ""
	var release chan struct{}
	held := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			actual.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		fault := ""
		var gate <-chan struct{}
		if (r.URL.Path == "/api/wol/send-execute" && (mode == "lose-execute" || mode == "reject-execute")) || (r.URL.Path == "/api/wol/send-preview" && mode == "hold-preview") || (r.URL.Path == "/api/wol/send-result" && mode == "hold-result") {
			fault = mode
			mode = ""
			if strings.HasPrefix(fault, "hold-") {
				gate = release
				held++
			}
		}
		mu.Unlock()
		buffer := httptest.NewRecorder()
		if fault == "reject-execute" {
			buffer.Header().Set("Content-Type", "application/json")
			buffer.WriteHeader(503)
			buffer.WriteString(`{"code":"outcome_unknown"}`)
		} else {
			actual.ServeHTTP(buffer, r)
		}
		event := map[string]any{"method": r.Method, "path": r.URL.Path, "status": buffer.Code, "fault": fault, "at": time.Now().UTC().Format(time.RFC3339Nano)}
		if buffer.Code == 200 && (r.URL.Path == "/api/wol/send-preview" || r.URL.Path == "/api/wol/send-execute" || r.URL.Path == "/api/wol/send-result" || r.URL.Path == "/api/cancel" || r.URL.Path == "/api/wol/unknown-acknowledge") {
			var public any
			if json.Unmarshal(buffer.Body.Bytes(), &public) == nil {
				event["response"] = public
			}
		}
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
		if gate != nil {
			<-gate
			mu.Lock()
			held--
			mu.Unlock()
		}
		if fault == "lose-execute" {
			conn, b, e := w.(http.Hijacker).Hijack()
			if e == nil {
				b.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{\"id\":")
				b.Flush()
				conn.Close()
			}
			return
		}
		for k, v := range buffer.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(buffer.Code)
		w.Write(buffer.Body.Bytes())
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(management)
	defer func() {
		mu.Lock()
		if release != nil {
			close(release)
		}
		mu.Unlock()
		adapter.mu.Lock()
		if adapter.release != nil {
			close(adapter.release)
		}
		adapter.mu.Unlock()
		srv.Close()
	}()
	send(map[string]any{"ready": true, "origin": "http://" + management.Addr().String(), "receiver": receiver.LocalAddr().String(), "interfaceName": browserWOLInterface, "username": "fixture-owner", "password": "synthetic enrolled server fixture", "mapping": "192.168.44.3:7 or :9 -> owned " + receiver.LocalAddr().String(), "productionInterfacesInvoked": false})
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var c browserWOLCommand
		if e = json.Unmarshal(scanner.Bytes(), &c); e != nil {
			t.Fatal(e)
		}
		switch c.Action {
		case "observe":
			snapshot, e := g.PublicState(p)
			if e != nil {
				t.Fatal(e)
			}
			mu.Lock()
			ev := append([]map[string]any{}, events...)
			h := held
			mu.Unlock()
			adapter.mu.Lock()
			stats := map[string]any{"interfaces": adapter.interfaces, "prepares": adapter.prepares, "writes": adapter.writes, "packets": append([]map[string]string{}, adapter.packets...), "targets": append([]wolwire.Target{}, adapter.targets...)}
			adapter.mu.Unlock()
			send(map[string]any{"id": c.ID, "state": snapshot, "events": ev, "held": h, "adapter": stats})
		case "fault":
			mu.Lock()
			if mode != "" || release != nil {
				mu.Unlock()
				t.Fatal("fault already armed")
			}
			switch c.Mode {
			case "lose-execute", "reject-execute":
				mode = c.Mode
			case "hold-preview", "hold-result":
				mode = c.Mode
				release = make(chan struct{})
			default:
				mu.Unlock()
				t.Fatal("unsupported fault")
			}
			mu.Unlock()
			send(map[string]any{"id": c.ID, "armed": c.Mode})
		case "transport":
			adapter.mu.Lock()
			switch c.Mode {
			case "unknown":
				adapter.unknown = true
			case "hold":
				adapter.hold = true
				adapter.release = make(chan struct{})
			default:
				adapter.mu.Unlock()
				t.Fatal("unsupported transport mode")
			}
			adapter.mu.Unlock()
			send(map[string]any{"id": c.ID, "armed": c.Mode})
		case "release":
			mu.Lock()
			if release != nil {
				close(release)
				release = nil
			}
			mu.Unlock()
			adapter.mu.Lock()
			if adapter.release != nil {
				close(adapter.release)
				adapter.release = nil
			}
			adapter.mu.Unlock()
			send(map[string]any{"id": c.ID, "released": true})
		case "replace-kind":
			plan, e := g.Preview(p, core.Spec{Name: c.Name, Listen: "127.0.0.1:18444", Target: "127.0.0.1:18445"})
			if e != nil {
				t.Fatal(e)
			}
			job, e := g.Execute(p, plan.ID, core.NewID())
			if e != nil {
				t.Fatal(e)
			}
			send(map[string]any{"id": c.ID, "job": job})
		case "stop":
			send(map[string]any{"id": c.ID, "stopped": true})
			return
		default:
			t.Fatal("unsupported private command")
		}
	}
	if e = scanner.Err(); e != nil && e != io.EOF {
		t.Fatal(e)
	}
}

// Guard the qualification fixture itself: an overly broad mapping or repeated
// writer could otherwise make browser counts misleading. No production adapter.
func TestWOLBrowserAdapterGuard(t *testing.T) {
	receiver, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer receiver.Close()
	a := &browserWOLAdapter{receiver: receiver}
	target := wolwire.Target{Config: wolwire.Config{MAC: "02:11:22:33:44:55", InterfaceName: browserWOLInterface, SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Mode: "unicast", DestinationIPv4: "192.168.44.3", Port: 9}, InterfaceIndex: 7, PayloadBytes: 102, Datagrams: 1}
	var packet [102]byte
	for i := 0; i < 6; i++ {
		packet[i] = 255
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], []byte{2, 17, 34, 51, 68, 85})
	}
	t.Run("mapping-rejects-other-destination-and-packet", func(t *testing.T) {
		wrong := target
		wrong.Config.DestinationIPv4 = "192.168.44.4"
		if _, e := a.Prepare(context.Background(), wrong, packet); e == nil {
			t.Fatal("unexpected destination admitted")
		}
		bad := packet
		bad[6] = 4
		if _, e := a.Prepare(context.Background(), target, bad); e == nil {
			t.Fatal("wrong packet admitted")
		}
		if a.prepares != 0 || a.writes != 0 {
			t.Fatal("rejection had side effects")
		}
	})
	t.Run("concurrent-repeat-exactly-one-loopback-datagram", func(t *testing.T) {
		sender, e := a.Prepare(context.Background(), target, packet)
		if e != nil {
			t.Fatal(e)
		}
		defer sender.Close()
		var wg sync.WaitGroup
		results := make([]wolwire.SendResult, 8)
		for i := range results {
			wg.Add(1)
			go func(i int) { defer wg.Done(); results[i] = sender.WriteOnce(time.Now().Add(250 * time.Millisecond)) }(i)
		}
		wg.Wait()
		for _, result := range results {
			if result.Disposition != wolwire.Accepted102 || result.Code != "" {
				t.Fatal(result)
			}
		}
		receiver.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 2048)
		n, from, e := receiver.ReadFromUDP(b)
		if e != nil || !from.IP.IsLoopback() || !bytes.Equal(b[:n], packet[:]) {
			t.Fatal("owned datagram", n, from, e)
		}
		receiver.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, _, e = receiver.ReadFromUDP(b); e == nil {
			t.Fatal("second datagram")
		} else if timeout, ok := e.(net.Error); !ok || !timeout.Timeout() {
			t.Fatal("expected bounded no-datagram timeout", e)
		}
		if a.writes != 1 {
			t.Fatal(a.writes)
		}
	})
	t.Run("close-before-write-zero-extra", func(t *testing.T) {
		sender, e := a.Prepare(context.Background(), target, packet)
		if e != nil {
			t.Fatal(e)
		}
		if e := sender.Close(); e != nil {
			t.Fatal(e)
		}
		if e := sender.Close(); e != nil {
			t.Fatal("Close must be resource-idempotent", e)
		}
		if r := sender.WriteOnce(time.Now().Add(time.Second)); r.Disposition != wolwire.NotInvoked || r.Code != "wol_cancelled" {
			t.Fatal(r)
		}
		if a.writes != 1 {
			t.Fatal("write after close")
		}
	})
}
