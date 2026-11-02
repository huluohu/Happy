package core

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestBackendDNSIPv6WithdrawnPreflightMakesNoLaterContacts(t *testing.T) {
	for _, action := range []string{"cancel", "close", "logout", "identity", "config"} {
		t.Run(action, func(t *testing.T) {
			target, e := net.Listen("tcp6", "[::1]:0")
			if e != nil {
				t.Fatal(e)
			}
			var contacts atomic.Int32
			targetDone := make(chan struct{})
			go func() {
				defer close(targetDone)
				for {
					c, e := target.Accept()
					if e != nil {
						return
					}
					contacts.Add(1)
					c.Close()
				}
			}()
			defer func() { target.Close(); <-targetDone }()
			var waiting atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			peer := newAliasDNSPeerAt(t, "[::1]:0", func(q dnsmessage.Message, _ bool) []byte {
				m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, Questions: q.Questions}
				return packAlias(m)
			}, func(c net.Conn, raw []byte) {
				var q dnsmessage.Message
				q.Unpack(raw)
				if waiting.Load() {
					once.Do(func() { close(entered) })
					<-release
				}
				answer := ipv6DNSReply(q, []string{"::1"})
				var size [2]byte
				binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
				c.Write(size[:])
				c.Write(answer)
			})
			g, owner, _ := accessGateway(t)
			s := ipv6Draft(t, peer.addr, "ipv6", false)
			_, port, _ := net.SplitHostPort(target.Addr().String())
			s.Target = "business.test:" + port
			s.Enabled = true
			plan, e := g.Preview(owner, s)
			if e != nil {
				t.Fatal(e)
			}
			profile, e := g.PreviewAccountChange(owner, AccountDraft{Operation: "profile", DisplayName: "withdraw fixture"}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			other, e := g.Preview(owner, Spec{Name: "other-withdraw", Kind: "tcp", Listen: freeAddress(t), Target: freeAddress(t)})
			if e != nil {
				t.Fatal(e)
			}
			waiting.Store(true)
			before := peer.tcp.Load()
			done := make(chan struct{})
			go func() { defer close(done); g.Execute(owner, plan.ID, "withdrawn-ipv6") }()
			<-entered
			// Release a VALID answer only AFTER withdrawal succeeds. Closing the gateway
			// may wait for the network worker; run it separately while checking acceptance.
			actionDone := make(chan error, 1)
			go func() {
				var e error
				switch action {
				case "cancel":
					e = g.Cancel(owner, plan.ID)
				case "close":
					g.Close()
				case "logout":
					g.RevokeAccountSession(owner)
				case "identity":
					_, e = g.ExecuteAccountChange(owner, profile.ID, "withdraw-identity")
				case "config":
					_, e = g.Execute(owner, other.ID, "withdraw-config")
				}
				actionDone <- e
			}()
			select {
			case e := <-actionDone:
				if e != nil {
					close(release)
					<-done
					t.Fatal(e)
				}
			case <-time.After(300 * time.Millisecond):
				close(release)
				<-done
				<-actionDone
				t.Fatal("withdrawal did not stop network worker promptly")
			}
			close(release)
			<-done
			if contacts.Load() != 0 || peer.tcp.Load() != before+1 {
				t.Fatal("withdrawn approval continued DNS/target contact", contacts.Load(), peer.tcp.Load()-before)
			}
		})
	}
}
func TestBackendDNSIPv6CancellationClosesAcceptedResolverTCP(t *testing.T) {
	var waiting atomic.Bool
	entered, closed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	peer := newAliasDNSPeerAt(t, "[::1]:0", func(q dnsmessage.Message, _ bool) []byte {
		return packAlias(dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, Questions: q.Questions})
	}, func(c net.Conn, raw []byte) {
		var q dnsmessage.Message
		q.Unpack(raw)
		if waiting.Load() {
			once.Do(func() { close(entered) })
			io.Copy(io.Discard, c)
			close(closed)
			return
		}
		answer := ipv6DNSReply(q, []string{"::1"})
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
		c.Write(size[:])
		c.Write(answer)
	})
	g, owner, _ := accessGateway(t)
	s := ipv6Draft(t, peer.addr, "ipv6", false)
	s.Enabled = true
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	waiting.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); g.Execute(owner, p.ID, "cancel-resolver6") }()
	<-entered
	if e = g.Cancel(owner, p.ID); e != nil {
		t.Fatal(e)
	}
	select {
	case <-closed:
	case <-time.After(200 * time.Millisecond):
		<-done
		t.Fatal("accepted resolver TCP outlived successful cancellation")
	}
	<-done
}
func TestBackendDNSIPv6CancellationClosesTargetTLSHandshake(t *testing.T) {
	listener, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	entered, closed := make(chan struct{}), make(chan struct{})
	go func() {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		b := make([]byte, 4096)
		n, e := c.Read(b)
		if e == nil && n > 0 {
			close(entered)
			io.Copy(io.Discard, c)
		}
		close(closed)
	}()
	peer := newAliasDNSPeerAt(t, "[::1]:0", func(q dnsmessage.Message, _ bool) []byte { return ipv6DNSReply(q, []string{"::1"}) })
	public, _ := frontendSyntheticMaterial(t)
	g, owner, _ := accessGateway(t)
	s := ipv6Draft(t, peer.addr, "ipv6", false)
	s.Enabled = true
	s.Target = "business.test:" + strings.Split(strings.TrimPrefix(listener.Addr().String(), "[::1]:"), ":")[0]
	s.UpstreamScheme = "https"
	s.TLSRootPEM = string(public)
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { defer close(done); g.Execute(owner, p.ID, "cancel-handshake6") }()
	<-entered
	if e = g.Cancel(owner, p.ID); e != nil {
		t.Fatal(e)
	}
	select {
	case <-closed:
	case <-time.After(200 * time.Millisecond):
		<-done
		t.Fatal("target TLS handshake outlived cancellation")
	}
	<-done
}
