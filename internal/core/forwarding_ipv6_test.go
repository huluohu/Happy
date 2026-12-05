package core

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestForwardingIPv6PolicyBoundary(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		for _, listen := range []string{"127.0.0.1:18080", "[::1]:18080"} {
			for _, target := range []string{"127.0.0.1:19090", "[::1]:19090"} {
				if err := validate(Spec{Name: "family", Kind: kind, Listen: listen, Target: target}); err != nil {
					t.Errorf("%s %s -> %s: %v", kind, listen, target, err)
				}
			}
		}
		for _, bad := range []string{"[::]:19090", "[::ffff:127.0.0.1]:19090", "127.0.0.2:19090", "[fd00::1]:19090", "[fe80::1%lo]:19090", "[2001:db8::1]:19090", "localhost:19090", "[0:0:0:0:0:0:0:1]:19090", "::1:19090", "[::1]:019090", "[::1]:80", "[::1]:65536"} {
			for _, targetSide := range []bool{false, true} {
				s := Spec{Name: "bad", Kind: kind, Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090"}
				if targetSide {
					s.Target = bad
				} else {
					s.Listen = bad
				}
				if validate(s) == nil {
					t.Errorf("accepted invalid endpoint %s target=%v", bad, targetSide)
				}
			}
		}
	}
	for _, kind := range []string{"http", "static"} {
		s := Spec{Name: "not-forward", Kind: kind, Listen: "[::1]:18080", Target: "127.0.0.1:19090", Site: ""}
		if kind == "static" {
			s.Target = ""
			s.Site = "site"
		}
		if validate(s) == nil {
			t.Errorf("expanded %s IPv6 listener", kind)
		}
	}
}

func forwardingFamilyAddress(v6 bool) string {
	if v6 {
		return "[::1]:0"
	}
	return "127.0.0.1:0"
}
func forwardingFamilyNetwork(protocol string, v6 bool) string {
	if v6 {
		return protocol + "6"
	}
	return protocol + "4"
}

func TestForwardingIPv6RealFamilyMatrix(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		for _, listen6 := range []bool{false, true} {
			for _, target6 := range []bool{false, true} {
				name := forwardingFamilyNetwork(protocol, listen6) + "-" + forwardingFamilyNetwork(protocol, target6)
				t.Run(name, func(t *testing.T) {
					g := openTest(t)
					s := Spec{Name: "matrix", Kind: protocol, Enabled: true}
					if protocol == "tcp" {
						up, err := net.Listen(forwardingFamilyNetwork("tcp", target6), forwardingFamilyAddress(target6))
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { up.Close() })
						go func() {
							for {
								c, e := up.Accept()
								if e != nil {
									return
								}
								go func() { defer c.Close(); io.Copy(c, c) }()
							}
						}()
						reserve, err := net.Listen(forwardingFamilyNetwork("tcp", listen6), forwardingFamilyAddress(listen6))
						if err != nil {
							t.Fatal(err)
						}
						s.Listen = reserve.Addr().String()
						reserve.Close()
						s.Target = up.Addr().String()
						applyForwardingSpec(t, g, s, "matrix-start")
						c, err := net.DialTimeout(forwardingFamilyNetwork("tcp", listen6), s.Listen, time.Second)
						if err != nil {
							t.Fatal(err)
						}
						defer c.Close()
						c.SetDeadline(time.Now().Add(2 * time.Second))
						if _, err = c.Write([]byte("cross-family")); err != nil {
							t.Fatal(err)
						}
						if err = c.(*net.TCPConn).CloseWrite(); err != nil {
							t.Fatal(err)
						}
						got, err := io.ReadAll(c)
						if err != nil || string(got) != "cross-family" {
							t.Fatalf("half-close echo %q %v", got, err)
						}
					} else {
						upAddr, err := net.ResolveUDPAddr(forwardingFamilyNetwork("udp", target6), forwardingFamilyAddress(target6))
						if err != nil {
							t.Fatal(err)
						}
						up, err := net.ListenUDP(forwardingFamilyNetwork("udp", target6), upAddr)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { up.Close() })
						go func() {
							b := make([]byte, 65536)
							for {
								n, peer, e := up.ReadFromUDP(b)
								if e != nil {
									return
								}
								up.WriteToUDP(b[:n], peer)
							}
						}()
						listenAddr, err := net.ResolveUDPAddr(forwardingFamilyNetwork("udp", listen6), forwardingFamilyAddress(listen6))
						if err != nil {
							t.Fatal(err)
						}
						reserve, err := net.ListenUDP(forwardingFamilyNetwork("udp", listen6), listenAddr)
						if err != nil {
							t.Fatal(err)
						}
						s.Listen = reserve.LocalAddr().String()
						reserve.Close()
						s.Target = up.LocalAddr().String()
						applyForwardingSpec(t, g, s, "matrix-start")
						address, err := net.ResolveUDPAddr(forwardingFamilyNetwork("udp", listen6), s.Listen)
						if err != nil {
							t.Fatal(err)
						}
						c, err := net.DialUDP(forwardingFamilyNetwork("udp", listen6), nil, address)
						if err != nil {
							t.Fatal(err)
						}
						defer c.Close()
						for _, size := range []int{0, 8193, 65507} {
							payload := bytes.Repeat([]byte{0xA3}, size)
							udpEcho(t, c, payload)
						}
					}
					s.Enabled = false
					applyForwardingSpec(t, g, s, "matrix-stop")
					if len(g.connectionBudget) != 0 {
						t.Fatal("budget retained after stop")
					}
				})
			}
		}
	}
}

// Both 65,508-byte datagrams really traverse IPv6 sockets. Unlike IPv4's
// sender-side EMSGSIZE boundary, these exercise the relay's defensive branches.
func TestForwardingIPv6UDPActualOversizeBothDirections(t *testing.T) {
	up, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	budget := make(chan struct{}, 128)
	u, err := newUDPRelay(Spec{Kind: "udp", Listen: "[::1]:0", Target: up.LocalAddr().String()}, budget)
	if err != nil {
		t.Fatal(err)
	}
	u.start()
	defer u.close()
	c, err := net.DialUDP("udp6", nil, u.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	oversized := make([]byte, 65508)
	if n, e := c.Write(oversized); e != nil || n != len(oversized) {
		t.Fatalf("actual IPv6 send: %d %v", n, e)
	}
	wait := func(f func(ForwardingDiagnostic) bool) {
		t.Helper()
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			if f(u.diagnostic.snapshot()) {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("diagnostics: %+v", u.diagnostic.snapshot())
	}
	wait(func(d ForwardingDiagnostic) bool { return d.UDP.Oversized == 1 })
	if len(budget) != 0 {
		t.Fatal("oversized ingress allocated a session")
	}
	if _, err = c.Write([]byte("valid")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 65536)
	up.SetReadDeadline(time.Now().Add(time.Second))
	n, peer, err := up.ReadFromUDP(b)
	if err != nil || string(b[:n]) != "valid" {
		t.Fatalf("oversize reached target or valid missing: %d %v", n, err)
	}
	if n, e := up.WriteToUDP(oversized, peer); e != nil || n != len(oversized) {
		t.Fatalf("actual oversized reply: %d %v", n, e)
	}
	wait(func(d ForwardingDiagnostic) bool { return d.UDP.ReplyOversized == 1 })
	c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err = c.Read(b); err == nil {
		t.Fatal("oversized reply escaped")
	}
	valid := bytes.Repeat([]byte{0xC7}, 65507)
	if _, err = up.WriteToUDP(valid, peer); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	n, err = c.Read(b)
	if err != nil || !bytes.Equal(b[:n], valid) {
		t.Fatalf("max reply: %d %v", n, err)
	}
	u.close()
	if len(budget) != 0 {
		t.Fatal("stop leaked budget")
	}
}

func TestForwardingIPv6ManagementGraph(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		for _, s := range []Spec{
			{Name: "direct", Kind: kind, Listen: "[::1]:18080", Target: "127.0.0.1:16666"},
			{Name: "direct", Kind: kind, Listen: "127.0.0.1:18080", Target: "[::1]:16666"},
			{Name: "direct", Kind: kind, Listen: "[::1]:16666", Target: "127.0.0.1:19090"},
		} {
			if validateManagementPort(s, 16666) == nil {
				t.Fatal("direct guard failed", s)
			}
		}
	}
	for _, rootKind := range []string{"tcp", "udp", "http", "private"} {
		root := Spec{Name: "root", Kind: rootKind, Listen: "[::1]:18080", Target: "127.0.0.1:18081", Enabled: true}
		if rootKind == "http" {
			root.Listen = "127.0.0.1:18080"
		}
		if rootKind == "private" {
			root = privateSpec()
			root.Name = "root"
			root.Enabled = true
			root.Target = "127.0.0.1:18081"
			root.Network.TargetCIDR = "127.0.0.1/32"
		}
		bridge := Spec{Name: "bridge", Kind: "tcp", Listen: "127.0.0.1:18081", Target: "[::1]:18082", Enabled: true}
		tail := Spec{Name: "tail", Kind: "tcp", Listen: "[::1]:18082", Target: "127.0.0.1:16666", Enabled: true}
		if validatePrivateManagementChains([]Spec{root, bridge, tail}, 16666) == nil {
			t.Fatal("multihop", rootKind)
		}
		g := openTest(t)
		g.state.Services = []Spec{root, bridge}
		if _, e := g.Preview(owner, tail); e == nil || e.Error() != "network_management_port_reserved" {
			t.Fatal("later tail edit opened management", rootKind)
		}
		tail.Target = "127.0.0.1:19090"
		g.state.Services = []Spec{root, bridge, tail}
		tail.Target = "[::1]:16666"
		if _, e := g.Preview(owner, tail); e == nil || e.Error() != "network_management_port_reserved" {
			t.Fatal("later target edit opened management", rootKind)
		}
		tail.Target = "127.0.0.1:19090"
		g.state.Services = []Spec{root, bridge, tail}
		changedBridge := bridge
		changedBridge.Target = "127.0.0.1:16666"
		if _, e := g.Preview(owner, changedBridge); e == nil || e.Error() != "network_management_port_reserved" {
			t.Fatal("ordinary IPv4 intermediary edit bypassed guarded root", rootKind, e)
		}
		tail.Target = root.Listen
		if e := validatePrivateManagementChains([]Spec{root, bridge, tail}, 16666); e != nil {
			t.Fatal("safe cycle", e)
		}
	}
}

func TestForwardingIPv6PersistenceAndOldReaderFixtures(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		t.Run(kind, func(t *testing.T) {
			g := openTest(t)
			s := Spec{Name: "persist", Kind: kind, Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090"}
			persist := func(label string) {
				t.Helper()
				applyForwardingSpec(t, g, s, label)
				loaded, err := load(g.path)
				if err != nil {
					t.Fatal(err)
				}
				if loaded.Services[0].Listen != s.Listen || loaded.Services[0].Target != s.Target {
					t.Fatal("persistence changed endpoint")
				}
				if dir := os.Getenv("HAPPY_IPV6_FIXTURE_DIR"); dir != "" {
					b, e := os.ReadFile(g.path)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(dir, kind+"-"+label+".json"), b, 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			persist("ipv4-control")
			s.Listen = "[::1]:18080"
			s.Target = "[::1]:19090"
			persist("ipv6-current")
			path := g.path
			g.Close()
			var err error
			g, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			s.Listen = "127.0.0.1:18080"
			s.Target = "127.0.0.1:19090"
			persist("ipv6-history-only")
			state, err := load(path)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, snapshot := range state.Snapshots {
				for _, old := range snapshot.Services {
					if forwardingIPv6(old) {
						found = true
					}
				}
			}
			if !found {
				t.Fatal("history fixture has no IPv6")
			}
			if state.Schema != 2 {
				t.Fatalf("ordinary permission unexpectedly upgraded schema: %d", state.Schema)
			}
		})
	}
}

func forwardingMarkerTarget(t *testing.T, v6 bool, marker byte) string {
	t.Helper()
	l, e := net.Listen(forwardingFamilyNetwork("tcp", v6), forwardingFamilyAddress(v6))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var b [1]byte
				for {
					if _, e := io.ReadFull(c, b[:]); e != nil {
						return
					}
					if _, e := c.Write([]byte{marker}); e != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}
func forwardingProbeMarker(t *testing.T, c net.Conn, want byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, e := c.Write([]byte{'x'}); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e := io.ReadFull(c, b[:]); e != nil || b[0] != want {
		t.Fatalf("marker %q want %q: %v", b, want, e)
	}
}
func TestForwardingIPv6TCPHotTargetListenerRollbackAndRestart(t *testing.T) {
	g := openTest(t)
	a := forwardingMarkerTarget(t, false, '4')
	b := forwardingMarkerTarget(t, true, '6')
	s := Spec{Name: "hot", Kind: "tcp", Listen: freeAddress(t), Target: a, Enabled: true}
	applyForwardingSpec(t, g, s, "hot-start")
	dial := func(network, address string) net.Conn {
		t.Helper()
		c, e := net.DialTimeout(network, address, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	old := dial("tcp4", s.Listen)
	forwardingProbeMarker(t, old, '4')
	first := forwardingView(t, g, owner, s.Name)["instance"]
	s.Target = b
	applyForwardingSpec(t, g, s, "hot-target6")
	if forwardingView(t, g, owner, s.Name)["instance"] == first {
		t.Fatal("hot target retained observation generation")
	}
	fresh := dial("tcp4", s.Listen)
	forwardingProbeMarker(t, fresh, '6')
	forwardingProbeMarker(t, old, '4')
	waitForwardingView(t, g, s.Name, func(d map[string]any) bool {
		v, _ := d["tcp"].(map[string]any)
		return v["accepted"] == float64(1) && v["active"] == float64(1)
	})
	occupied, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	blocked := s
	blocked.Listen = occupied.Addr().String()
	p, e := g.Preview(owner, blocked)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "hot-bind-fail")
	if e == nil && j.Status == "succeeded" {
		t.Fatal("occupied listener accepted")
	}
	forwardingProbeMarker(t, fresh, '6')
	forwardingProbeMarker(t, old, '4')
	occupied.Close()
	s.Listen = blocked.Listen
	applyForwardingSpec(t, g, s, "hot-listen6")
	old.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	if _, e := old.Read(buf[:]); e == nil {
		t.Fatal("old listener connection survived replacement")
	}
	live := dial("tcp6", s.Listen)
	forwardingProbeMarker(t, live, '6')
	path := g.path
	g.Close()
	if len(g.connectionBudget) != 0 {
		t.Fatal("restart retained budget")
	}
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	live = dial("tcp6", s.Listen)
	forwardingProbeMarker(t, live, '6')
	s.Enabled = false
	applyForwardingSpec(t, g, s, "hot-stop")
	if len(g.connectionBudget) != 0 {
		t.Fatal("stop retained budget")
	}
	live.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := live.Read(buf[:]); e == nil {
		t.Fatal("stop did not reclaim IPv6 connection")
	}
}

func TestForwardingIPv6UDPStopBeforeTargetChangeAndRestart(t *testing.T) {
	g := openTest(t)
	makeTarget := func(v6 bool) string {
		t.Helper()
		a, e := net.ResolveUDPAddr(forwardingFamilyNetwork("udp", v6), forwardingFamilyAddress(v6))
		if e != nil {
			t.Fatal(e)
		}
		u, e := net.ListenUDP(forwardingFamilyNetwork("udp", v6), a)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { u.Close() })
		go func() {
			b := make([]byte, 65536)
			for {
				n, p, e := u.ReadFromUDP(b)
				if e != nil {
					return
				}
				u.WriteToUDP(b[:n], p)
			}
		}()
		return u.LocalAddr().String()
	}
	a, b := makeTarget(false), makeTarget(true)
	reserve, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
	if e != nil {
		t.Fatal(e)
	}
	listen := reserve.LocalAddr().String()
	reserve.Close()
	s := Spec{Name: "udp-life", Kind: "udp", Listen: listen, Target: a, Enabled: true}
	applyForwardingSpec(t, g, s, "udp-start4")
	probe := func() {
		t.Helper()
		network, e := forwardingSocketNetwork("udp", s.Listen)
		if e != nil {
			t.Fatal(e)
		}
		addr, _ := net.ResolveUDPAddr(network, s.Listen)
		c, e := net.DialUDP(network, nil, addr)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		udpEcho(t, c, []byte("cross-life"))
	}
	probe()
	first := forwardingView(t, g, owner, s.Name)["instance"]
	changed := s
	changed.Target = b
	if _, e := g.Preview(owner, changed); e == nil || e.Error() != "udp_policy_change_requires_restart" {
		t.Fatal("active cross-family target changed", e)
	}
	probe()
	s.Enabled = false
	applyForwardingSpec(t, g, s, "udp-stop4")
	if len(g.connectionBudget) != 0 {
		t.Fatal("UDP stop leaked budget")
	}
	s.Target = b
	s.Enabled = true
	applyForwardingSpec(t, g, s, "udp-start6")
	probe()
	if forwardingView(t, g, owner, s.Name)["instance"] == first {
		t.Fatal("UDP restart retained generation")
	}
	occupied, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	changed = s
	changed.Listen = occupied.LocalAddr().String()
	p, e := g.Preview(owner, changed)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "udp-listen-fail")
	if e == nil && j.Status == "succeeded" {
		t.Fatal("UDP occupied listener accepted")
	}
	probe()
	occupied.Close()
	s = changed
	applyForwardingSpec(t, g, s, "udp-listen4")
	probe()

	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	probe()
	s.Enabled = false
	applyForwardingSpec(t, g, s, "udp-final-stop")
	if len(g.connectionBudget) != 0 {
		t.Fatal("UDP restart stop leaked budget")
	}
}

func TestForwardingIPv6OrdinaryScopeAndPrivateBoundary(t *testing.T) {
	g := openTest(t)
	scoped := Principal{Actor: "local-scoped", Session: "scoped", Role: "owner", Scoped: true, ServiceNames: map[string]bool{"allowed": true}}
	for _, kind := range []string{"tcp", "udp"} {
		s := Spec{Name: "allowed", Kind: kind, Listen: "[::1]:18080", Target: "127.0.0.1:19090"}
		if _, e := g.Preview(scoped, s); e != nil {
			t.Fatal("ordinary scoped loopback denied", kind, e)
		}
		s.Name = "denied"
		if _, e := g.Preview(scoped, s); e == nil {
			t.Fatal("service scope bypassed")
		}
		s = privateSpec()
		s.Kind = kind
		s.Listen = "[::1]:18080"
		if validate(s) == nil {
			t.Fatal("private IPv6 listener accepted")
		}
		s = privateSpec()
		s.Kind = kind
		s.Target = "[::1]:19090"
		s.Network.TargetCIDR = "::1/128"
		if validate(s) == nil {
			t.Fatal("private IPv6 target accepted")
		}
	}
}
func TestForwardingIPv6RestartManagementGuard(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		g := openTest(t)
		s := Spec{Name: "guard", Kind: kind, Listen: "[::1]:18080", Target: "127.0.0.1:19090"}
		applyForwardingSpec(t, g, s, "guard-save")
		path := g.path
		state := g.state
		g.Close()
		state.Services[0].Enabled = true
		state.Services[0].Target = "127.0.0.1:18081"
		state.Services = append(state.Services, Spec{Name: "bridge", Kind: "tcp", Listen: "127.0.0.1:18081", Target: "[::1]:16666", Enabled: true})
		if e := save(path, state); e != nil {
			t.Fatal(e)
		}
		called := false
		opened, e := OpenWithOptions(path, OpenOptions{StartupCheck: func(string) error { called = true; return nil }})
		if e == nil {
			opened.Close()
			t.Fatal("unsafe saved management graph opened")
		}
		if called {
			t.Fatal("startup began before saved graph rejected")
		}
	}
}
