//go:build linux && amd64

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/server"
)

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
	for _, l := range []*net.TCPListener{relay, aPublic, bPublic} {
		_ = l.Close()
	}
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
	if err := stockRelay.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stockRelay.Process.Kill(); _ = stockRelay.Wait() }()
	p := ordinaryTCPProfile{Version: 1, Namespace: "owned-host-fixture", ControlPort: control, Services: []ordinaryTCPService{
		{ID: "alpha", RelayPort: aRelay, TargetPort: aTarget, Credentials: putMaterial("alpha", creds[1])},
		{ID: "beta", RelayPort: bRelay, TargetPort: bTarget, Credentials: putMaterial("beta", creds[2])},
	}}
	m, err := newOrdinaryTCPManager(ctx, &p, func(ctx context.Context, svc ordinaryTCPService, out io.Writer) error {
		return runOrdinaryTCPChild(ctx, p, svc, frpc, hostFRPCSHA, out)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	m.observe = observeOrdinaryTCPRefusal
	view := func(id string) server.OrdinaryTCPView {
		t.Helper()
		for _, row := range m.Views() {
			if row.ID == id {
				return row
			}
		}
		t.Fatal("missing owned service", id)
		return server.OrdinaryTCPView{}
	}
	prepare := func(id, action string) server.OrdinaryTCPCommand {
		t.Helper()
		r := view(id)
		c := server.OrdinaryTCPCommand{ID: id, Revision: r.Revision, Action: action, Actor: "owner-fixture", Session: "session-fixture"}
		plan, err := m.Review(ctx, c)
		if err != nil {
			t.Fatal("review", err)
		}
		c.Plan, c.Confirm = plan.Plan, true
		return c
	}
	for _, svc := range p.Services {
		if _, err := m.Change(ctx, prepare(svc.ID, "start")); err != nil {
			t.Fatal(err)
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
	fresh := func(port int, payload string) net.Conn {
		t.Helper()
		for until := time.Now().Add(7 * time.Second); time.Now().Before(until) && ctx.Err() == nil; {
			c, err := net.DialTimeout("tcp4", address(port), 100*time.Millisecond)
			if err == nil {
				if exchange(c, payload) == nil {
					t.Cleanup(func() { _ = c.Close() })
					return c
				}
				_ = c.Close()
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("owned stock relay did not provide a working stream")
		return nil
	}
	a, b := fresh(aRelay, "old-a-before-stop"), fresh(bRelay, "old-b-before-stop")
	previousB := view("beta")
	c := prepare("alpha", "stop")
	receipt, err := m.Change(ctx, c)
	if err != nil || receipt.State != "stopped" || receipt.ID != c.ID || receipt.ActionPlan != c.Plan || receipt.StoppedFromRevision != c.Revision {
		t.Fatal("exact A process exit missing", receipt, err)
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
	_ = fresh(bRelay, "new-b-after-stop").Close()
	if view("beta") != previousB || stockRelay.Process.Signal(syscall.Signal(0)) != nil {
		t.Fatal("B or the original relay restarted")
	}
	if _, err := m.Change(ctx, c); !errors.Is(err, errOrdinaryTCPConflict) {
		t.Fatal("replay of exact consumed stop plan was accepted", err)
	}
}
