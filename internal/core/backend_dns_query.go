package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Only exact transaction/question matches can request fallback. TC UDP bodies
// are not decoded: truncation can legally end in the middle of a resource.
func backendDNSResponseHeader(raw []byte, q dnsmessage.Message) (dnsmessage.Header, error) {
	if len(raw) < 12 || len(raw) > 4096 || binary.BigEndian.Uint16(raw[4:6]) != 1 {
		return dnsmessage.Header{}, fail("backend_dns_unavailable")
	}
	// Validate only the question before TC fallback: body may be truncated, but
	// a forward/compressed malformed question must never expand TCP contact.
	end, valid := dnsWireNameEnd(raw, 12, len(raw))
	if !valid || end+4 > len(raw) {
		return dnsmessage.Header{}, fail("backend_dns_unavailable")
	}
	var p dnsmessage.Parser
	h, e := p.Start(raw)
	if e != nil || h.ID != q.ID || !h.Response || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess {
		return h, fail("backend_dns_unavailable")
	}
	question, e := p.Question()
	if e != nil || question.Type != q.Questions[0].Type || question.Class != dnsmessage.ClassINET || !strings.EqualFold(question.Name.String(), q.Questions[0].Name.String()) {
		return h, fail("backend_dns_unavailable")
	}
	if _, e = p.Question(); e != dnsmessage.ErrSectionDone {
		return h, fail("backend_dns_unavailable")
	}
	return h, nil
}
func exchangeBackendDNS(ctx context.Context, resolver, name string, kind dnsmessage.Type) (dnsmessage.Message, error) {
	var out dnsmessage.Message
	resolverIP, port, valid := parseBackendEndpoint(resolver)
	if !valid || !privateBackendAddress(resolverIP) || (port < 1024 && port != 53) {
		return out, fail("backend_dns_unavailable")
	}
	udpNetwork, tcpNetwork := "udp4", "tcp4"
	if resolverIP.Is6() {
		udpNetwork, tcpNetwork = "udp6", "tcp6"
	}
	bad := func() (dnsmessage.Message, error) { return out, fail("backend_dns_unavailable") }
	var id [2]byte
	if _, e := rand.Read(id[:]); e != nil {
		return bad()
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}}}
	raw, e := q.Pack()
	if e != nil {
		return bad()
	}
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	exchange := func(network string) ([]byte, error) {
		c, e := (&net.Dialer{}).DialContext(ctx, network, resolver)
		if e != nil {
			return nil, e
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		if e = c.SetDeadline(deadline); e != nil {
			return nil, e
		}
		if network == "tcp4" || network == "tcp6" {
			frame := make([]byte, 2+len(raw))
			binary.BigEndian.PutUint16(frame, uint16(len(raw)))
			copy(frame[2:], raw)
			if _, e = io.Copy(c, strings.NewReader(string(frame))); e != nil {
				return nil, e
			}
			var size [2]byte
			if _, e = io.ReadFull(c, size[:]); e != nil {
				return nil, e
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 12 || n > 4096 {
				return nil, fail("backend_dns_unavailable")
			}
			b := make([]byte, n)
			_, e = io.ReadFull(c, b)
			return b, e
		}
		if _, e = c.Write(raw); e != nil {
			return nil, e
		}
		b := make([]byte, 4097)
		n, e := c.Read(b)
		if e != nil || n > 4096 {
			return nil, fail("backend_dns_unavailable")
		}
		return b[:n], nil
	}
	response, e := exchange(udpNetwork)
	if e != nil {
		return bad()
	}
	h, e := backendDNSResponseHeader(response, q)
	if e != nil {
		return bad()
	}
	if h.Truncated {
		response, e = exchange(tcpNetwork)
		if e != nil {
			return bad()
		}
		h, e = backendDNSResponseHeader(response, q)
		if e != nil || h.Truncated {
			return bad()
		}
	}
	if !validDNSWireEnvelope(response) || out.Unpack(response) != nil {
		return bad()
	}
	return out, nil
}

// The path is checked as a graph, not trusted record ordering. Every answer
// must belong to the unique reachable path or its final address RRset.
func backendDNSQuery(ctx context.Context, resolver, name string, kind dnsmessage.Type) ([]string, []string, uint32, error) {
	bad := func() ([]string, []string, uint32, error) { return nil, nil, 0, fail("backend_dns_unavailable") }
	var chain []string
	visited := map[string]bool{name: true}
	ttl := uint32(60)
	for {
		m, e := exchangeBackendDNS(ctx, resolver, name, kind)
		if e != nil {
			return nil, nil, 0, e
		}
		aliases := map[string]string{}
		addresses := map[string][]string{}
		for _, rr := range m.Answers {
			owner, e := canonicalBusinessDomain(strings.TrimSuffix(rr.Header.Name.String(), "."))
			if e != nil || rr.Header.Class != dnsmessage.ClassINET || rr.Header.TTL == 0 {
				return bad()
			}
			if rr.Header.TTL < ttl {
				ttl = rr.Header.TTL
			}
			switch body := rr.Body.(type) {
			case *dnsmessage.CNAMEResource:
				target, e := canonicalBusinessDomain(strings.TrimSuffix(body.CNAME.String(), "."))
				if e != nil || aliases[owner] != "" || len(addresses[owner]) > 0 {
					return bad()
				}
				aliases[owner] = target
			case *dnsmessage.AResource:
				if kind != dnsmessage.TypeA || aliases[owner] != "" {
					return bad()
				}
				addresses[owner] = append(addresses[owner], netip.AddrFrom4(body.A).String())
			case *dnsmessage.AAAAResource:
				if kind != dnsmessage.TypeAAAA || aliases[owner] != "" {
					return bad()
				}
				addresses[owner] = append(addresses[owner], netip.AddrFrom16(body.AAAA).String())
			default:
				return bad()
			}
		}
		advanced := false
		for aliases[name] != "" {
			next := aliases[name]
			delete(aliases, name)
			if visited[next] || len(chain) >= 8 {
				return bad()
			}
			visited[next] = true
			chain = append(chain, next)
			name = next
			advanced = true
		}
		if len(aliases) > 0 {
			return bad()
		}
		ips := addresses[name]
		delete(addresses, name)
		if len(addresses) > 0 {
			return bad()
		}
		if len(ips) > 0 {
			return ips, chain, ttl, nil
		}
		proof := false
		for _, rr := range m.Authorities {
			if rr.Header.Type != dnsmessage.TypeSOA {
				continue
			}
			soa, ok := rr.Body.(*dnsmessage.SOAResource)
			if !ok {
				return bad()
			}
			zone := strings.TrimSuffix(strings.ToLower(rr.Header.Name.String()), ".")
			if rr.Header.Class != dnsmessage.ClassINET || zone != "" && name != zone && !strings.HasSuffix(name, "."+zone) || rr.Header.TTL == 0 || soa.MinTTL == 0 {
				return nil, nil, 0, fail("backend_dns_negative_unverified")
			}
			proof = true
			if rr.Header.TTL < ttl {
				ttl = rr.Header.TTL
			}
			if soa.MinTTL < ttl {
				ttl = soa.MinTTL
			}
		}
		if proof {
			return nil, chain, ttl, nil
		}
		if !advanced {
			return nil, nil, 0, fail("backend_dns_negative_unverified")
		}
		// CNAME-only answer: the next query uses this same explicitly approved resolver.
	}
}
