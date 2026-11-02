//go:build ignore

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebSocketFixtureEchoesRepeatedLiveFrames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(websocketEcho))
	defer server.Close()
	stream, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprint(stream, "GET /socket HTTP/1.1\r\nHost: fixture\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	reader := bufio.NewReader(stream)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != 101 {
		t.Fatal("upgrade", err)
	}
	for frame := 0; frame < 2; frame++ {
		packet := []byte{0x81, 0x87, 1, 2, 3, 4}
		for i, v := range []byte("fixture") {
			packet = append(packet, v^packet[2+i%4])
		}
		if _, err = stream.Write(packet); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 9)
		if _, err = io.ReadFull(reader, reply); err != nil {
			t.Fatalf("frame%d not echoed: %v", frame+1, err)
		}
		if string(reply) != "\x81\x07fixture" {
			t.Fatal("unexpected frame")
		}
	}
}

func TestBackendDNSFixtureModesAreActualBoundedPackets(t *testing.T) {
	peer, e := newFixtureBackendDNS("127.0.0.1:0", "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.close()
	query := func(kind dnsmessage.Type) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("private-fixture.invalid."), Type: kind, Class: dnsmessage.ClassINET}}}
		raw, _ := m.Pack()
		c, e := net.DialTimeout("udp4", peer.conn.LocalAddr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write(raw)
		b := make([]byte, 4096)
		n, e := c.Read(b)
		if e != nil {
			t.Fatal(e)
		}
		var r dnsmessage.Message
		if e = r.Unpack(b[:n]); e != nil {
			t.Fatal(e)
		}
		return r
	}
	if len(query(dnsmessage.TypeA).Answers) != 1 || len(query(dnsmessage.TypeAAAA).Answers) != 0 {
		t.Fatal("bad initial DNS answer")
	}
	if !peer.configure("mixed", "") {
		t.Fatal("mode refused")
	}
	if len(query(dnsmessage.TypeAAAA).Answers) != 1 {
		t.Fatal("mixed answer missing")
	}
	if !peer.configure("nxdomain", "") {
		t.Fatal("mode refused")
	}
	if query(dnsmessage.TypeA).RCode != dnsmessage.RCodeNameError {
		t.Fatal("NXDOMAIN missing")
	}
	if peer.configure("alternate", "8.8.8.8") || peer.configure("unbounded", "") {
		t.Fatal("invalid fixture control accepted")
	}
}

func TestBackendDNSFixtureCNAMEAndTCP(t *testing.T) {
	p, e := newFixtureBackendDNS("127.0.0.1:0", "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	if !p.configure("cname-tcp", "") {
		t.Fatal("mode")
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 17}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("private-fixture.invalid."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, _ := q.Pack()
	u, e := net.DialTimeout("udp4", p.conn.LocalAddr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(time.Second))
	u.Write(raw)
	buf := make([]byte, 4096)
	n, e := u.Read(buf)
	if e != nil {
		t.Fatal(e)
	}
	var answer dnsmessage.Message
	if e = answer.Unpack(buf[:n]); e != nil || !answer.Truncated {
		t.Fatal(answer, e)
	}
	c, e := net.DialTimeout("tcp4", p.tcp.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(raw)))
	c.Write(append(size[:], raw...))
	if _, e = io.ReadFull(c, size[:]); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, e = io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	if e = answer.Unpack(b); e != nil || answer.Truncated || len(answer.Answers) != 2 || answer.Answers[0].Header.Type != dnsmessage.TypeCNAME || answer.Answers[1].Header.Name.String() != "edge.private-fixture.invalid." {
		t.Fatal(answer, e)
	}
}

func TestBackendDNSFixtureNativeIPv6AndNegativeA(t *testing.T) {
	p, e := newFixtureBackendDNS("[::1]:0", "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	p.mu.Lock()
	p.ipv6 = "::1"
	p.mu.Unlock()
	query := func(kind dnsmessage.Type, tcp bool) dnsmessage.Message {
		t.Helper()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 19}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("private-fixture.invalid."), Type: kind, Class: dnsmessage.ClassINET}}}
		raw, _ := q.Pack()
		network := "udp6"
		if tcp {
			network = "tcp6"
		}
		c, e := net.DialTimeout(network, p.conn.LocalAddr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var size [2]byte
		var b []byte
		if tcp {
			binary.BigEndian.PutUint16(size[:], uint16(len(raw)))
			c.Write(append(size[:], raw...))
			if _, e = io.ReadFull(c, size[:]); e != nil {
				t.Fatal(e)
			}
			b = make([]byte, int(binary.BigEndian.Uint16(size[:])))
			_, e = io.ReadFull(c, b)
		} else {
			c.Write(raw)
			b = make([]byte, 4096)
			var n int
			n, e = c.Read(b)
			b = b[:n]
		}
		if e != nil {
			t.Fatal(e)
		}
		var answer dnsmessage.Message
		if e = answer.Unpack(b); e != nil {
			t.Fatal(e)
		}
		return answer
	}
	if !p.configure("cname-tcp", "") {
		t.Fatal("mode")
	}
	if !query(dnsmessage.TypeAAAA, false).Truncated {
		t.Fatal("missing UDP6 truncation")
	}
	m := query(dnsmessage.TypeAAAA, true)
	if m.Truncated || len(m.Answers) != 2 || m.Answers[1].Body.(*dnsmessage.AAAAResource).AAAA != [16]byte{15: 1} {
		t.Fatal(m)
	}
	p.configure("ipv6-only", "")
	m = query(dnsmessage.TypeA, false)
	if len(m.Answers) != 0 || len(m.Authorities) != 1 || m.Authorities[0].Header.Type != dnsmessage.TypeSOA {
		t.Fatal("negative A proof", m)
	}
	p.configure("mixed", "")
	m = query(dnsmessage.TypeAAAA, false)
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA[10] != 0xff {
		t.Fatal("mapped denial fixture", m)
	}
	if p.configure("ipv6-alternate", "fe80::1") || p.configure("ipv6-alternate", "::ffff:127.0.0.1") {
		t.Fatal("unbounded IPv6 alternate")
	}
}
