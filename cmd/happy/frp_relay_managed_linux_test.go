//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"syscall"
	"testing"

	"happy.local/happy/internal/server"
)

func TestManagedFRPRelayAcceptsOnlyLocalPrivateBinding(t *testing.T) {
	m, err := openManagedFRPRelay(context.Background(), t.TempDir(), "/root-owned/frps", strings.Repeat("a", 64), 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	if err = m.validate(p, false); err != nil {
		t.Fatalf("private loopback rejected: %v", err)
	}
	for _, bad := range []server.FRPVisitorProfile{
		{RelayIP: "0.0.0.0", RelayPort: 17441, Token: p.Token, VisitorSecret: p.VisitorSecret},
		{RelayIP: p.RelayIP, RelayPort: 16666, Token: p.Token, VisitorSecret: p.VisitorSecret},
		{RelayIP: p.RelayIP, RelayPort: p.RelayPort, Token: p.Token, VisitorSecret: p.Token},
	} {
		if m.validate(bad, false) == nil {
			t.Fatalf("unsafe binding or grant accepted: %s:%d", bad.RelayIP, bad.RelayPort)
		}
	}
	assigned := privateFRPRelayAddresses([]net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("172.30.92.2"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("198.51.100.1"), Mask: net.CIDRMask(24, 32)},
	})
	if !slices.Equal(assigned, []string{"127.0.0.1", "172.30.92.2"}) {
		t.Fatalf("listener addresses not limited to assigned private IPs: %v", assigned)
	}

	peer, err := parseFRPPeer(m.args(p, "/private"))
	if err != nil || peer.role != "relay" || peer.mode != "stcp" || peer.target != 0 || peer.visitor != 0 {
		t.Fatal("relay escaped role or mode")
	}
	if e := m.persist(p); e != nil {
		t.Fatal(e)
	}
	other, e := openManagedFRPRelay(context.Background(), m.root.Name(), "/root-owned/frps", strings.Repeat("a", 64), 16666)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if v := other.View(); v.State != "stopped" || v.RelayIP != p.RelayIP || v.RelayPort != p.RelayPort {
		t.Fatal("relay profile failed stopped recovery")
	}
}

func TestManagedFRPRelayRestrictedAddressDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		addrs    []net.Addr
		err      error
		exact    bool
		checked  bool
		expected []string
	}{
		{name: "denied netlink, confirmed loopback", err: fmt.Errorf("netlink: %w", syscall.EPERM), exact: true, checked: true, expected: []string{"127.0.0.1"}},
		{name: "denied netlink, no loopback", err: syscall.EACCES, checked: true},
		{name: "unrelated discovery failure", err: errors.New("malformed result"), exact: true},
		{name: "successful empty discovery stays empty", exact: true},
		{name: "ordinary discovery stays authoritative", exact: true, addrs: []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.1.2"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("198.51.100.2"), Mask: net.CIDRMask(24, 32)},
		}, expected: []string{"192.168.1.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checked := false
			got := discoverManagedFRPRelayAddresses(
				func() ([]net.Addr, error) { return tc.addrs, tc.err },
				func() bool { checked = true; return tc.exact },
			)
			if !slices.Equal(got, tc.expected) || checked != tc.checked {
				t.Fatalf("discovered=%v checkedLoopback=%v", got, checked)
			}
		})
	}
}

func TestManagedFRPRelayPinsApprovedServiceKey(t *testing.T) {
	pin := strings.Repeat("c", 64)
	handler := pinnedPrivateFRPAdmissionHandler("/test", false, pin)
	for _, test := range []struct {
		key  string
		want string
	}{
		{pin, `"reject":false`}, {strings.Repeat("d", 64), `"reject":true`},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1/test?op=NewProxy&version=0.1.0", strings.NewReader(`{"version":"0.1.0","op":"NewProxy","content":{"proxy_name":"happy-peer-stcp","proxy_type":"stcp","remote_port":0,"sk":"`+test.key+`"}}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler(w, r)
		if !strings.Contains(w.Body.String(), test.want) {
			t.Fatalf("unexpected admission: %s", w.Body.String())
		}
	}
}

func TestManagedFRPRestoredRelayReportsSavedBindUnavailability(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	open := func() *managedFRPVisitor {
		t.Helper()
		m, err := openManagedFRPRelay(ctx, dir, "/root-owned/frps", strings.Repeat("a", 64), 16666)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		return m
	}
	old := open()
	p := server.FRPVisitorProfile{RelayIP: "127.227.223.219", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	if managedFRPRelayAddressLocal(p.RelayIP) {
		t.Fatal("test fixture address is unexpectedly assigned locally")
	}
	if err := old.persist(p); err != nil {
		t.Fatal(err)
	}
	restored := open()
	v := restored.View()
	got, err := json.Marshal(v)
	if err != nil || v.State != "stopped" || v.RelayIP != p.RelayIP || !strings.Contains(string(got), `"bindAddressUnavailable":true`) {
		t.Fatalf("saved address state was not reported: %s (%v)", got, err)
	}
	if _, err := restored.Change(server.FRPVisitorCommand{Action: "start", Revision: v.Revision, Confirm: true}); err == nil || err.Error() != "frp_visitor_invalid" {
		t.Fatalf("start never bypasses the current local address check: %v", err)
	}
	after := restored.View()
	if after.State != v.State || after.Revision != v.Revision || after.RelayIP != v.RelayIP {
		t.Fatal("failed start changed the saved role")
	}
}
