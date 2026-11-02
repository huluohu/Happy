package core

import (
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func ipv6DNSReply(q dnsmessage.Message, ips []string) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
	for _, raw := range ips {
		a := netip.MustParseAddr(raw)
		rr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 2}}
		if q.Questions[0].Type == dnsmessage.TypeA && a.Is4() {
			rr.Body = &dnsmessage.AResource{A: a.As4()}
		} else if q.Questions[0].Type == dnsmessage.TypeAAAA && a.Is6() {
			rr.Body = &dnsmessage.AAAAResource{AAAA: a.As16()}
		} else {
			continue
		}
		m.Answers = append(m.Answers, rr)
	}
	if len(m.Answers) == 0 {
		m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 2}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), MinTTL: 2}}}
	}
	return packAlias(m)
}
func ipv6Draft(t *testing.T, resolver, family string, prefer bool) Spec {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"kind": "http", "name": "ipv6-web", "listen": freeAddress(t), "target": "business.test:19090", "backendDNS": map[string]any{"resolver": resolver, "family": family, "preferIPv6": prefer}})
	var s Spec
	if e := json.Unmarshal(raw, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestBackendDNSIPv6AndDualObservation(t *testing.T) {
	for _, v := range []struct {
		family  string
		ips     []string
		allowed bool
	}{{"ipv6", []string{"::1"}, true}, {"dual", []string{"127.0.0.1", "::1"}, true}, {"dual", []string{"::1"}, true}, {"dual", []string{"127.0.0.1"}, true}, {"", []string{"127.0.0.1", "::1"}, false}, {"ipv6", []string{"127.0.0.1", "::1"}, false}, {"dual", []string{"127.0.0.1", "::ffff:127.0.0.1"}, false}, {"dual", []string{"127.0.0.1", "2001:db8::1"}, false}, {"ipv6", []string{"fe80::1"}, false}, {"ipv6", []string{"ff02::1"}, false}, {"ipv6", []string{"::"}, false}, {"ipv6", []string{"fd42::1"}, false}, {"ipv6", []string{"fc00::1"}, false}} {
		t.Run(v.family+"/"+v.ips[0], func(t *testing.T) {
			p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte { return ipv6DNSReply(q, v.ips) })
			s := ipv6Draft(t, p.addr, v.family, false)
			o, e := resolveBackendDNS(context.Background(), s)
			if (e == nil) != v.allowed {
				t.Fatal(o, e, v.allowed)
			}
			if v.allowed {
				if !reflect.DeepEqual(o.Addresses, v.ips) {
					t.Fatal(o)
				}
			}
		})
	}
}
func TestBackendDNSIPv6ResolverUDPAndTCP(t *testing.T) {
	p := newAliasDNSPeerAt(t, "[::1]:0", func(q dnsmessage.Message, tcp bool) []byte {
		raw := ipv6DNSReply(q, []string{"::1"})
		if !tcp {
			var m dnsmessage.Message
			m.Unpack(raw)
			m.Truncated = true
			m.Answers = nil
			m.Authorities = nil
			return packAlias(m)
		}
		return raw
	})
	s := ipv6Draft(t, p.addr, "ipv6", false)
	o, e := resolveBackendDNS(context.Background(), s)
	if e != nil || !reflect.DeepEqual(o.Addresses, []string{"::1"}) || p.tcp.Load() != 2 {
		t.Fatal(o, e, p.tcp.Load())
	}
}
func TestBackendDNSIPv6ExplicitSelectionAndPrivateRanges(t *testing.T) {
	p := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte { return ipv6DNSReply(q, []string{"10.77.0.2", "fd42:77::2"}) })
	s := ipv6Draft(t, p.addr, "dual", true)
	raw, _ := json.Marshal(s)
	var draft map[string]any
	json.Unmarshal(raw, &draft)
	draft["listen"] = "10.77.0.3:18080"
	draft["network"] = map[string]any{"mode": "private-v1", "sourceCIDRs": []string{"10.77.0.0/24"}, "targetCIDR": "10.77.0.0/24", "targetIPv6CIDR": "fd42:77::/64"}
	raw, _ = json.Marshal(draft)
	json.Unmarshal(raw, &s)
	o, e := resolveBackendDNS(context.Background(), s)
	if e != nil {
		t.Fatal(o, e)
	}
	s.BackendDNS.Addresses = o.Addresses
	a, _, ok := backendDNSTarget(s)
	if !ok || a.String() != "fd42:77::2" {
		t.Fatal("preference ignored", a, ok)
	}
	if e = validate(s); e != nil {
		t.Fatal("private dual policy", e)
	}
}
