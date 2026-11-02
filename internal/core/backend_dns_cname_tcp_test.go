package core

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type aliasDNSPeer struct {
	addr    string
	tcp     atomic.Int32
	handler func(dnsmessage.Message, bool) []byte
}

func newAliasDNSPeer(t *testing.T, handler func(dnsmessage.Message, bool) []byte, wire ...func(net.Conn, []byte)) *aliasDNSPeer {
	return newAliasDNSPeerAt(t, "127.0.0.1:0", handler, wire...)
}
func newAliasDNSPeerAt(t *testing.T, address string, handler func(dnsmessage.Message, bool) []byte, wire ...func(net.Conn, []byte)) *aliasDNSPeer {
	t.Helper()
	tcp, e := net.Listen("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	udp, e := net.ListenPacket("udp", tcp.Addr().String())
	if e != nil {
		tcp.Close()
		t.Fatal(e)
	}
	p := &aliasDNSPeer{addr: tcp.Addr().String(), handler: handler}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b := make([]byte, 4096)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(b[:n]) == nil {
				raw := handler(q, false)
				if raw != nil {
					udp.WriteTo(raw, a)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			p.tcp.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				var size [2]byte
				if _, e := io.ReadFull(c, size[:]); e != nil {
					return
				}
				b := make([]byte, int(binary.BigEndian.Uint16(size[:])))
				if _, e := io.ReadFull(c, b); e != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(b) != nil {
					return
				}
				if len(wire) > 0 {
					wire[0](c, b)
					return
				}
				raw := handler(q, true)
				if raw == nil {
					time.Sleep(200 * time.Millisecond)
					return
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(raw)))
				c.Write(size[:1])
				c.Write(size[1:])
				for _, v := range raw {
					if _, e := c.Write([]byte{v}); e != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { udp.Close(); tcp.Close(); wg.Wait() })
	return p
}
func aliasRecord(owner, target string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target + ".")}}
}
func aliasReply(q dnsmessage.Message, chain []string, terminalTTL uint32, includeAddress bool) dnsmessage.Message {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
	name := strings.TrimSuffix(q.Questions[0].Name.String(), ".")
	for _, next := range chain {
		m.Answers = append(m.Answers, aliasRecord(name, next, 2))
		name = next
	}
	if includeAddress && q.Questions[0].Type == dnsmessage.TypeA {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: terminalTTL}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}})
	}
	if q.Questions[0].Type == dnsmessage.TypeAAAA {
		m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: terminalTTL}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), MinTTL: terminalTTL}}}
	}
	return m
}
func packAlias(m dnsmessage.Message) []byte {
	b, e := m.Pack()
	if e != nil {
		panic(e)
	}
	return b
}
func TestBackendDNSCNAMEInlineAndFollowup(t *testing.T) {
	for _, follow := range []bool{false, true} {
		t.Run(map[bool]string{false: "inline", true: "followup"}[follow], func(t *testing.T) {
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
				if follow && q.Questions[0].Name.String() == "upstream.test." {
					m := aliasReply(q, []string{"edge.test"}, 60, false)
					m.Authorities = nil
					return packAlias(m)
				}
				chain := []string{}
				if !follow {
					chain = []string{"edge.test", "final.test"}
				}
				return packAlias(aliasReply(q, chain, 30, true))
			})
			s := Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}
			o, e := resolveBackendDNS(context.Background(), s)
			if e != nil || !reflect.DeepEqual(o.Addresses, []string{"127.0.0.1"}) || o.TTLSeconds != 2 {
				t.Fatal(o, e)
			}
		})
	}
}
func TestBackendDNSTCPTruncatedFallback(t *testing.T) {
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, tcp bool) []byte {
		m := aliasReply(q, []string{"edge.test"}, 20, true)
		if !tcp {
			m.Truncated = true
			m.Answers = nil
			m.Authorities = nil
		}
		return packAlias(m)
	})
	o, e := resolveBackendDNS(context.Background(), Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}})
	if e != nil || len(o.Addresses) != 1 || p.tcp.Load() != 2 {
		t.Fatal(o, e, p.tcp.Load())
	}
}
func TestBackendDNSCNAMEUnsafeChains(t *testing.T) {
	for _, mode := range []string{"loop", "depth", "conflicting", "address-with-alias", "foreign", "family-mismatch", "ttl-zero", "negative-foreign", "invalid-name"} {
		t.Run(mode, func(t *testing.T) {
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
				chain := []string{"edge.test"}
				switch mode {
				case "loop":
					chain = []string{"edge.test", "upstream.test"}
				case "depth":
					chain = []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test", "i.test"}
				case "family-mismatch":
					if q.Questions[0].Type == dnsmessage.TypeAAAA {
						chain = []string{"other.test"}
					}
				case "invalid-name":
					chain = []string{"_invalid.test"}
				}
				m := aliasReply(q, chain, 30, true)
				switch mode {
				case "conflicting":
					m.Answers = append(m.Answers, aliasRecord("upstream.test", "other.test", 2))
				case "address-with-alias":
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}})
				case "foreign":
					m.Answers[0].Header.Name = dnsmessage.MustNewName("foreign.test.")
				case "ttl-zero":
					m.Answers[0].Header.TTL = 0
				case "negative-foreign":
					if len(m.Authorities) > 0 {
						m.Authorities[0].Header.Name = dnsmessage.MustNewName("foreign.test.")
					}
				}
				return packAlias(m)
			})
			if o, e := resolveBackendDNS(context.Background(), Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}); e == nil {
				t.Fatal("unsafe accepted", o)
			}
		})
	}
}
func TestBackendDNSTCPInvalidAndCancellation(t *testing.T) {
	for _, mode := range []string{"udp-id", "udp-question", "tcp-id", "tcp-question", "tcp-tc", "tcp-short", "tcp-timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, tcp bool) []byte {
				m := aliasReply(q, nil, 30, true)
				if !tcp {
					m.Truncated = true
					m.Answers = nil
					m.Authorities = nil
				}
				switch mode {
				case "udp-id":
					if !tcp {
						m.ID++
					}
				case "udp-question":
					if !tcp {
						m.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("foreign.test."), Type: q.Questions[0].Type, Class: dnsmessage.ClassINET}}
					}
				case "tcp-id":
					if tcp {
						m.ID++
					}
				case "tcp-question":
					if tcp {
						m.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("foreign.test."), Type: q.Questions[0].Type, Class: dnsmessage.ClassINET}}
					}
				case "tcp-tc":
					m.Truncated = true
				case "tcp-short":
					if tcp {
						return []byte{1, 2, 3}
					}
				case "tcp-timeout", "cancel":
					if tcp {
						return nil
					}
				}
				return packAlias(m)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			start := time.Now()
			if o, e := resolveBackendDNS(ctx, Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}); e == nil {
				t.Fatal("unsafe accepted", o)
			}
			if time.Since(start) > 300*time.Millisecond {
				t.Fatal("cancellation exceeded bound")
			}
			if strings.HasPrefix(mode, "udp-") && p.tcp.Load() != 0 {
				t.Fatal("invalid UDP triggered TCP")
			}
		})
	}
}

func TestBackendDNSCNAMEBindingAndLease(t *testing.T) {
	var changed atomic.Bool
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
		alias := "edge.test"
		if changed.Load() {
			alias = "changed.test"
		}
		return packAlias(aliasReply(q, []string{alias}, 30, true))
	})
	s := Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr, Addresses: []string{"127.0.0.1"}, CNAMEChain: []string{"edge.test"}}}
	if e := validateBackendDNS(s); e != nil {
		t.Fatal(e)
	}
	clone := copySpec(s)
	clone.BackendDNS.CNAMEChain[0] = "untrusted.test"
	if s.BackendDNS.CNAMEChain[0] != "edge.test" {
		t.Fatal("shallow chain")
	}
	if e := checkBackendDNSPins(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	r := newBackendDNSRuntime(s, nil)
	defer r.close()
	if e := r.ensure(context.Background()); e != nil {
		t.Fatal(e)
	}
	d := r.diagnostic()
	d.Observation.CNAMEChain[0] = "untrusted.test"
	if r.diagnostic().Observation.CNAMEChain[0] != "edge.test" {
		t.Fatal("mutable published chain")
	}
	changed.Store(true)
	if e := checkBackendDNSPins(context.Background(), s); e == nil {
		t.Fatal("alias-only changed approval accepted")
	}
	if e := r.verify(context.Background(), true); e == nil {
		t.Fatal("alias-only changed lease accepted")
	}
	changed.Store(false)
	if e := r.ensure(context.Background()); e == nil {
		t.Fatal("latch healed")
	}
	if r.diagnostic().Code != "backend_dns_changed" {
		t.Fatal(r.diagnostic())
	}
}
func TestBackendDNSCNAMEEightAndTerminalNegativeTTL(t *testing.T) {
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
		m := aliasReply(q, []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test"}, 30, true)
		if len(m.Authorities) > 0 {
			m.Authorities[0].Body.(*dnsmessage.SOAResource).MinTTL = 1
		}
		return packAlias(m)
	})
	o, e := resolveBackendDNS(context.Background(), Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}})
	if e != nil || len(o.CNAMEChain) != 8 || o.TTLSeconds != 1 {
		t.Fatal(o, e)
	}
}

func TestBackendDNSReviewCNAMEFormatFence(t *testing.T) {
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
		return packAlias(aliasReply(q, []string{"edge.test"}, 30, true))
	})
	g, owner, _ := accessGateway(t)
	s := Spec{Name: "alias-policy", Kind: "http", Listen: freeAddress(t), Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, plan.ID, "alias-format")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	state, _ := g.Snapshot(owner)
	if state.Schema != 10 {
		t.Fatalf("alias authority needs old-binary rejection, schema=%d", state.Schema)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	if inspectRecoveryState(raw).Format != "enrolled" {
		t.Fatal("schema10 inspection")
	}
	disk, e := localDecodeState(raw)
	if e != nil {
		t.Fatal(e)
	}
	disk.Schema = 9
	downgraded, _ := json.Marshal(disk)
	if inspectRecoveryState(downgraded).Format != "invalid" {
		t.Fatal("schema9 accepted alias authority")
	}
	disk.Schema = 4
	disk.Snapshots = append(disk.Snapshots, ConfigSnapshot{Services: disk.Services})
	disk.Services = nil
	backendDNSSchema(&disk)
	if disk.Schema != 10 {
		t.Fatal("snapshot floor", disk.Schema)
	}
}
func TestBackendDNSReviewMalformedTCQuestionDoesNotContactTCP(t *testing.T) {
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, tcp bool) []byte {
		if tcp {
			return packAlias(aliasReply(q, nil, 30, true))
		}
		raw := packAlias(aliasReply(q, nil, 30, false))
		h := append([]byte{}, raw[:12]...)
		binary.BigEndian.PutUint16(h[2:4], 0x8200)
		binary.BigEndian.PutUint16(h[6:8], 0)
		binary.BigEndian.PutUint16(h[8:10], 0)
		name := raw[12 : len(raw)-4]
		return append(append(append(h, 0xc0, 18), raw[len(raw)-4:]...), name...)
	})
	_, _, _, e := backendDNSQuery(context.Background(), p.addr, "upstream.test", dnsmessage.TypeA)
	if e == nil || p.tcp.Load() != 0 {
		t.Fatal("malformed question expanded TCP contact", e, p.tcp.Load())
	}
}
func TestBackendDNSReviewExecuteSlowLookupDoesNotBlockState(t *testing.T) {
	var slow atomic.Bool
	entered := make(chan struct{}, 1)
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
		if slow.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			return nil
		}
		return packAlias(aliasReply(q, nil, 30, true))
	})
	g, owner, _ := accessGateway(t)
	s := Spec{Name: "slow-dns", Kind: "http", Listen: freeAddress(t), Target: "upstream.test:19090", Enabled: true, BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	slow.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); g.Execute(owner, plan.ID, "slow-dns-approval") }()
	<-entered
	start := time.Now()
	_, e = g.Snapshot(owner)
	elapsed := time.Since(start)
	<-done
	if e != nil || elapsed > 200*time.Millisecond {
		t.Fatal("management waited on approval DNS", elapsed, e)
	}
}
func TestBackendDNSReviewTCPBoundaryProofs(t *testing.T) {
	for _, mode := range []string{"partial-prefix", "partial-body", "oversize", "accepted-cancel", "udp-budget"} {
		t.Run(mode, func(t *testing.T) {
			accepted, closed := make(chan struct{}), make(chan struct{})
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, tcp bool) []byte {
				if mode == "udp-budget" {
					time.Sleep(200 * time.Millisecond)
				}
				m := aliasReply(q, nil, 30, true)
				m.Truncated = true
				m.Answers = nil
				m.Authorities = nil
				return packAlias(m)
			}, func(c net.Conn, raw []byte) {
				close(accepted)
				var q dnsmessage.Message
				q.Unpack(raw)
				answer := packAlias(aliasReply(q, nil, 30, true))
				var size [2]byte
				binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
				switch mode {
				case "partial-prefix":
					c.Write(size[:1])
				case "partial-body":
					c.Write(size[:])
					c.Write(answer[:4])
				case "oversize":
					c.Write([]byte{0x10, 1})
				case "udp-budget":
					time.Sleep(600 * time.Millisecond)
					c.Write(size[:])
					c.Write(answer)
					return
				}
				io.Copy(io.Discard, c)
				close(closed)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			if mode == "udp-budget" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
			}
			defer cancel()
			done := make(chan error, 1)
			start := time.Now()
			go func() { _, _, _, e := backendDNSQuery(ctx, p.addr, "upstream.test", dnsmessage.TypeA); done <- e }()
			<-accepted
			if mode == "accepted-cancel" {
				cancel()
			}
			if e := <-done; e == nil {
				t.Fatal("incomplete or over-budget TCP succeeded")
			}
			elapsed := time.Since(start)
			if mode == "udp-budget" {
				if elapsed > 900*time.Millisecond {
					t.Fatal("UDP did not consume shared budget", elapsed)
				}
			} else {
				select {
				case <-closed:
				case <-time.After(200 * time.Millisecond):
					t.Fatal("cancellation did not close accepted TCP")
				}
				if elapsed > 250*time.Millisecond {
					t.Fatal("bounded frame rejection stalled", elapsed)
				}
			}
		})
	}
}
func TestBackendDNSReviewFollowupDepthCycleAndTTL(t *testing.T) {
	for _, mode := range []string{"eight", "nine", "cycle"} {
		t.Run(mode, func(t *testing.T) {
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
				name := strings.TrimSuffix(q.Questions[0].Name.String(), ".")
				index := 0
				if name != "upstream.test" {
					fmt.Sscanf(name, "edge%d.test", &index)
				}
				limit := 8
				if mode == "nine" {
					limit = 9
				}
				if index < limit {
					next := fmt.Sprintf("edge%d.test", index+1)
					if mode == "cycle" && index == 2 {
						next = "upstream.test"
					}
					m := aliasReply(q, []string{next}, 30, false)
					m.Authorities = nil
					if index == 0 {
						m.Answers[0].Header.TTL = 1
					}
					return packAlias(m)
				}
				return packAlias(aliasReply(q, nil, 30, true))
			})
			o, e := resolveBackendDNS(context.Background(), Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}})
			if mode == "eight" {
				if e != nil || len(o.CNAMEChain) != 8 || o.TTLSeconds != 1 {
					t.Fatal(o, e)
				}
			} else if e == nil {
				t.Fatal("unsafe cross-packet path", o)
			}
		})
	}
}

func TestBackendDNSReviewPreflightRevalidatesAfterUnlock(t *testing.T) {
	for _, action := range []string{"cancel", "config", "identity", "close", "repeat"} {
		t.Run(action, func(t *testing.T) {
			var waiting atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
				if waiting.Load() {
					once.Do(func() { close(entered) })
					<-release
				}
				return packAlias(aliasReply(q, nil, 30, true))
			})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("owned")) }))
			defer server.Close()
			g, owner, _ := accessGateway(t)
			s := Spec{Name: "dns-flight", Kind: "http", Listen: freeAddress(t), Target: "upstream.test:" + strings.Split(server.Listener.Addr().String(), ":")[1], Enabled: true, BackendDNS: &BackendDNSPolicy{Resolver: p.addr}}
			plan, e := g.Preview(owner, s)
			if e != nil {
				t.Fatal(e)
			}
			other, e := g.Preview(owner, Spec{Name: "other", Kind: "tcp", Listen: freeAddress(t), Target: freeAddress(t)})
			if e != nil {
				t.Fatal(e)
			}
			profile, e := g.PreviewAccountChange(owner, AccountDraft{Operation: "profile", DisplayName: "Changed during preflight"}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			waiting.Store(true)
			type outcome struct {
				j Job
				e error
			}
			done := make(chan outcome, 1)
			go func() { j, e := g.Execute(owner, plan.ID, "dns-flight-key"); done <- outcome{j, e} }()
			<-entered
			changed := make(chan outcome, 1)
			go func() {
				var j Job
				var e error
				switch action {
				case "cancel":
					e = g.Cancel(owner, plan.ID)
				case "config":
					j, e = g.Execute(owner, other.ID, "other-during-dns")
				case "identity":
					j, e = g.ExecuteAccountChange(owner, profile.ID, "identity-during-dns")
				case "close":
					g.Close()
				case "repeat":
					j, e = g.Execute(owner, plan.ID, "dns-flight-key")
				}
				changed <- outcome{j, e}
			}()
			var change outcome
			select {
			case change = <-changed:
			case <-time.After(300 * time.Millisecond):
				close(release)
				<-done
				<-changed
				t.Fatal("management mutation/read blocked by DNS")
			}
			close(release)
			result := <-done
			if change.e != nil {
				t.Fatal(change.e)
			}
			switch action {
			case "close":
				if result.e == nil || result.e.Error() != "outcome_unknown" {
					t.Fatal(result)
				}
			case "repeat":
				if change.j.Status != "running" || result.j.Status != "succeeded" || change.j.ID != result.j.ID {
					t.Fatal(change, result)
				}
			default:
				want := map[string]string{"cancel": "cancelled", "config": "config_conflict", "identity": "approval_binding"}[action]
				if result.e != nil || result.j.Status != "failed" || result.j.Code != want {
					t.Fatal(result, want)
				}
				snapshot, e := g.Snapshot(owner)
				if e != nil {
					t.Fatal(e)
				}
				for _, service := range snapshot.Services {
					if service.Name == s.Name {
						t.Fatal("stale candidate committed")
					}
				}
				found := false
				for _, job := range snapshot.Jobs {
					if job.ID == result.j.ID {
						found = true
						if job.Status != "failed" {
							t.Fatal(job)
						}
					}
					if change.j.ID != "" && job.ID == change.j.ID && job.Status != "succeeded" {
						t.Fatal("other receipt overwritten", job)
					}
				}
				if !found {
					t.Fatal("failed original receipt lost")
				}
			}
		})
	}
}

// DNS wire order is not the alias path. Every answer must still belong to the
// unique path, including when that path continues in a later response.
func TestBackendDNSShuffledUniqueChainAcrossPackets(t *testing.T) {
	for _, follow := range []bool{false, true} {
		t.Run(fmt.Sprint(follow), func(t *testing.T) {
			var queries atomic.Int32
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
				queries.Add(1)
				name := strings.TrimSuffix(q.Questions[0].Name.String(), ".")
				chain := []string{"a.test", "b.test", "c.test", "d.test"}
				terminal := true
				if follow {
					if name == "upstream.test" {
						chain = []string{"a.test", "b.test"}
						terminal = false
					} else {
						if name != "b.test" {
							panic("unexpected owned chain query")
						}
						chain = []string{"c.test", "d.test"}
					}
				}
				m := aliasReply(q, chain, 30, terminal)
				if !terminal {
					m.Authorities = nil
				} else if len(m.Authorities) > 0 {
					m.Authorities[0].Body.(*dnsmessage.SOAResource).MinTTL = 1
				}
				for i, j := 0, len(m.Answers)-1; i < j; i, j = i+1, j-1 {
					m.Answers[i], m.Answers[j] = m.Answers[j], m.Answers[i]
				}
				return packAlias(m)
			})
			o, e := resolveBackendDNS(context.Background(), Spec{Kind: "http", Target: "upstream.test:19090", BackendDNS: &BackendDNSPolicy{Resolver: p.addr}})
			wantQueries := int32(2)
			if follow {
				wantQueries = 4
			}
			if e != nil || !reflect.DeepEqual(o.CNAMEChain, []string{"a.test", "b.test", "c.test", "d.test"}) || !reflect.DeepEqual(o.Addresses, []string{"127.0.0.1"}) || o.TTLSeconds != 1 || queries.Load() != wantQueries {
				t.Fatal(o, e, queries.Load())
			}
		})
	}
}
