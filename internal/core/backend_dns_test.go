package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A real owned UDP DNS peer, mutable only behind a lock. No OS/external resolver.
type backendDNSPeer struct {
	conn  *net.UDPConn
	mu    sync.Mutex
	ips   []string
	ttl   uint32
	mode  string
	count int
	done  chan struct{}
}

func newBackendDNSPeer(t *testing.T) *backendDNSPeer {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	p := &backendDNSPeer{conn: c, ips: []string{"127.0.0.1"}, ttl: 2, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		buf := make([]byte, 4096)
		for {
			n, addr, e := c.ReadFromUDP(buf)
			if e != nil {
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buf[:n]) != nil || len(request.Questions) != 1 {
				continue
			}
			q := request.Questions[0]
			p.mu.Lock()
			ips, ttl, mode := append([]string{}, p.ips...), p.ttl, p.mode
			p.count++
			p.mu.Unlock()
			if mode == "timeout" {
				continue
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
			if mode == "id" {
				response.ID++
			}
			if mode == "question" {
				response.Questions[0].Name = dnsmessage.MustNewName("foreign.test.")
			}
			if mode == "truncated" {
				response.Truncated = true
			}
			if mode == "nxdomain" {
				response.RCode = dnsmessage.RCodeNameError
			}
			if mode == "cname" {
				response.Answers = append(response.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("other.test.")}})
			} else if mode != "empty" && mode != "nxdomain" {
				for _, ip := range ips {
					a := net.ParseIP(ip)
					name := q.Name
					if mode == "foreign" {
						name = dnsmessage.MustNewName("foreign.test.")
					}
					h := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: ttl}
					if q.Type == dnsmessage.TypeA && !strings.Contains(ip, ":") {
						var bytes [4]byte
						copy(bytes[:], a.To4())
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: bytes}})
					}
					if q.Type == dnsmessage.TypeAAAA && strings.Contains(ip, ":") {
						var bytes [16]byte
						copy(bytes[:], a.To16())
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: bytes}})
					}
				}
			}
			if q.Type == dnsmessage.TypeAAAA && len(response.Answers) == 0 && mode != "no-negative-proof" {
				negative := ttl
				zone := q.Name
				if mode == "short-negative" {
					negative = 1
				}
				if mode == "zero-negative" {
					negative = 0
				}
				if mode == "foreign-negative" {
					zone = dnsmessage.MustNewName("foreign.test.")
				}
				response.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."), Serial: 1, Refresh: 60, Retry: 60, Expire: 300, MinTTL: negative}}}
			}
			raw, e := response.Pack()
			if e == nil && mode == "bad-a-length" && q.Type == dnsmessage.TypeA {
				binary.BigEndian.PutUint16(raw[len(raw)-6:len(raw)-4], 0)
			}
			if e == nil && mode == "oversized-negative" && q.Type == dnsmessage.TypeAAAA {
				at := bytes.Index(raw, []byte{0, 6, 0, 1, 0, 0, 0, 60})
				if at >= 0 {
					binary.BigEndian.PutUint16(raw[at+8:at+10], 65535)
				}
			}
			if e == nil && mode == "malformed-negative" && q.Type == dnsmessage.TypeAAAA {
				raw = raw[:len(raw)-1]
			}
			if e == nil {
				c.WriteToUDP(raw, addr)
			}
		}
	}()
	t.Cleanup(func() { c.Close(); <-p.done })
	return p
}
func (p *backendDNSPeer) change(ips []string, ttl uint32, mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ips = ips
	p.ttl = ttl
	p.mode = mode
}
func (p *backendDNSPeer) queries() int { p.mu.Lock(); defer p.mu.Unlock(); return p.count }
func backendDNSSpec(t *testing.T, p *backendDNSPeer) Spec {
	return Spec{Name: "dns-web", Kind: "http", Listen: freeAddress(t), Target: "upstream.test:19090", Enabled: false, BackendDNS: &BackendDNSPolicy{Resolver: p.conn.LocalAddr().String()}}
}

func TestBackendDNSRealObservationAndPacketBoundary(t *testing.T) {
	p := newBackendDNSPeer(t)
	s := backendDNSSpec(t, p)
	o, e := resolveBackendDNS(context.Background(), s)
	if e != nil || !reflect.DeepEqual(o.Addresses, []string{"127.0.0.1"}) || o.TTLSeconds != 2 || o.ExpiresAt.Sub(o.CheckedAt) != 2*time.Second || p.queries() != 2 {
		t.Fatal(o, e, p.queries())
	}
	for _, test := range []struct {
		name, mode string
		ips        []string
		ttl        uint32
	}{
		{"wrong-id", "id", []string{"127.0.0.1"}, 2}, {"wrong-question", "question", []string{"127.0.0.1"}, 2}, {"foreign-answer", "foreign", []string{"127.0.0.1"}, 2}, {"cname", "cname", nil, 2}, {"truncated", "truncated", nil, 2}, {"nxdomain", "nxdomain", nil, 2}, {"empty", "empty", nil, 2}, {"ttl-zero", "", []string{"127.0.0.1"}, 0}, {"public", "", []string{"8.8.8.8"}, 2}, {"loopback-alias", "", []string{"127.0.0.1", "127.0.0.2"}, 2}, {"ipv6-only", "", []string{"::1"}, 2}, {"mapped", "", []string{"::ffff:127.0.0.1"}, 2}, {"mixed", "", []string{"127.0.0.1", "::1"}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			p.change(test.ips, test.ttl, test.mode)
			if value, e := resolveBackendDNS(context.Background(), s); e == nil {
				t.Fatal("unsafe answer accepted", value)
			}
		})
	}
	p.change([]string{"127.0.0.1"}, 3600, "")
	o, e = resolveBackendDNS(context.Background(), s)
	if e != nil || o.TTLSeconds != 60 {
		t.Fatal(o, e)
	}
	p.change(nil, 2, "timeout")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, e := resolveBackendDNS(ctx, s); e == nil || time.Since(start) > time.Second {
		t.Fatal("canceled DNS did not stop", e)
	}
}

func TestBackendDNSGatewayAuthoritativePinsExecuteChangeAndSchema(t *testing.T) {
	p := newBackendDNSPeer(t)
	g, owner, _ := accessGateway(t)
	var contacts atomic.Int64
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.Host)) }))
	target.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			contacts.Add(1)
		}
	}
	target.Start()
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	s := backendDNSSpec(t, p)
	s.Target = "UPSTREAM.TEST.:" + port
	s.BackendDNS.Addresses = []string{"client-forged-not-an-IP"}
	viewer := owner
	viewer.Role = "viewer"
	before := p.queries()
	if _, e := g.Preview(viewer, s); e == nil || p.queries() != before {
		t.Fatal("unauthorized DNS traffic")
	}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if plan.After.Target != "upstream.test:"+port || !reflect.DeepEqual(plan.After.BackendDNS.Addresses, []string{"127.0.0.1"}) || plan.BackendDNS == nil || contacts.Load() != 0 {
		t.Fatal(plan, contacts.Load())
	}
	if _, e = g.Execute(owner, plan.ID, "save-dns"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(owner)
	if state.Schema != 9 {
		t.Fatal("schema", state.Schema)
	}
	s = plan.After
	s.Enabled = true
	plan, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	p.change([]string{"127.0.0.2"}, 2, "")
	job, e := g.Execute(owner, plan.ID, "changed-at-execute")
	if e != nil || job.Status != "failed" || contacts.Load() != 0 {
		t.Fatal(job, e, contacts.Load())
	}
	state, _ = g.Snapshot(owner)
	if state.Services[0].Enabled {
		t.Fatal("failed candidate adopted")
	}
	p.change(nil, 2, "timeout")
	before = p.queries()
	s = state.Services[0]
	s.Enabled = false
	plan, e = g.Preview(owner, s)
	if e != nil || p.queries() != before {
		t.Fatal("stop depended on DNS", e)
	}
	if _, e = g.Execute(owner, plan.ID, "stop-dns-down"); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	var disk diskState
	if e = json.Unmarshal(data, &disk); e != nil {
		t.Fatal(e)
	}
	if inspectRecoveryState(data).Format != "enrolled" {
		t.Fatal("valid schema9 not inspectable")
	}
	disk.Schema = 8
	data, _ = json.Marshal(disk)
	if inspectRecoveryState(data).Format != "invalid" {
		t.Fatal("schema8 accepted DNS state")
	}
	g.Close()
	reopened, e := Open(g.path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	freshOwner, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "dns-restart-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := reopened.Snapshot(owner); e == nil {
		t.Fatal("old session resumed")
	}
	snapshot, e := reopened.Snapshot(freshOwner)
	if e != nil {
		t.Fatal(e)
	}
	if snapshot.Schema != 9 {
		t.Fatal("schema lost", snapshot.Schema)
	}
}

func TestBackendDNSRestartRechecksManagementResolver(t *testing.T) {
	p := newBackendDNSPeer(t)
	g, owner, _ := accessGateway(t)
	s := backendDNSSpec(t, p)
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "save-resolver-check"); e != nil {
		t.Fatal(e)
	}
	g.Close()
	_, port, _ := net.SplitHostPort(p.conn.LocalAddr().String())
	n, _ := strconv.Atoi(port)
	reopened, e := OpenWithOptions(g.path, OpenOptions{ManagementPort: n})
	if e == nil {
		reopened.Close()
		t.Fatal("management resolver alias accepted after restart")
	}
}

func TestBackendDNSScopedOwnerCannotRemovePinPolicy(t *testing.T) {
	p := newBackendDNSPeer(t)
	g, owner, target := accessGateway(t)
	s := backendDNSSpec(t, p)
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "save-scoped-dns"); e != nil {
		t.Fatal(e)
	}
	scope, e := g.PreviewAccountChange(owner, AccountDraft{Operation: "scope", TargetID: target.ID, Scoped: true, ServiceNames: []string{s.Name}}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(owner, scope.ID, "scope-dns-owner"); e != nil {
		t.Fatal(e)
	}
	scoped, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "scoped-dns-session")
	if e != nil {
		t.Fatal(e)
	}
	s = plan.After
	s.BackendDNS = nil
	s.Target = "127.0.0.1:19090"
	before := p.queries()
	if _, e = g.Preview(scoped, s); e == nil {
		t.Fatal("scoped owner removed protected DNS permission")
	}
	if p.queries() != before {
		t.Fatal("scoped mutation queried DNS")
	}
}

func TestBackendDNSRejectsResolvedSelfLoop(t *testing.T) {
	p := newBackendDNSPeer(t)
	s := backendDNSSpec(t, p)
	_, port, _ := net.SplitHostPort(s.Listen)
	s.Target = "upstream.test:" + port
	s.BackendDNS.Addresses = []string{"127.0.0.1"}
	if validate(s) == nil {
		t.Fatal("domain hid self-loop literal endpoint")
	}
}

func TestBackendDNSReviewBoundsNegativeAAAAProofTTL(t *testing.T) {
	peer := newBackendDNSPeer(t)
	s := backendDNSSpec(t, peer)
	peer.change([]string{"127.0.0.1"}, 60, "short-negative")
	o, e := resolveBackendDNS(context.Background(), s)
	if e != nil || o.TTLSeconds != 1 {
		t.Fatal("negative AAAA lifetime ignored", o.TTLSeconds, e)
	}
	for _, mode := range []string{"zero-negative", "foreign-negative"} {
		peer.change([]string{"127.0.0.1"}, 60, mode)
		if _, e := resolveBackendDNS(context.Background(), s); e == nil {
			t.Fatal("invalid negative proof accepted", mode)
		}
	}
	peer.change([]string{"127.0.0.1"}, 60, "no-negative-proof")
	o, e = resolveBackendDNS(context.Background(), s)
	if e == nil {
		t.Fatal("absence without SOA proof received a lease", o.TTLSeconds)
	}
}

func TestBackendDNSReviewRejectsMalformedResourceEnvelope(t *testing.T) {
	peer := newBackendDNSPeer(t)
	s := backendDNSSpec(t, peer)
	for _, mode := range []string{"bad-a-length", "oversized-negative", "malformed-negative"} {
		t.Run(mode, func(t *testing.T) {
			peer.change([]string{"127.0.0.1"}, 60, mode)
			if _, e := resolveBackendDNS(context.Background(), s); e == nil {
				t.Fatal("malformed DNS resource length accepted", mode)
			}
		})
	}
}
