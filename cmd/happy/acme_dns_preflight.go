package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const acmeDNSCheckCommand = "acme-dns-alias-check"

var errACMEDNSCheckUsage = errors.New("acme_dns_alias_check_usage")
var errACMEDNSCheckDenied = errors.New("acme_dns_alias_check_no_exact_answer")

func acmeLocalDNSHost(s string) bool {
	if len(s) < 3 || len(s) > 238 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range []byte(label) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}

func runACMEDNSCheck(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 || ctx == nil || out == nil {
		return errACMEDNSCheckUsage
	}
	params := map[string]string{}
	for _, field := range args {
		key, value, ok := strings.Cut(field, "=")
		if !ok || value == "" || params[key] != "" || key != "--name" && key != "--alias" && key != "--server" {
			return errACMEDNSCheckUsage
		}
		params[key] = value
	}
	name := strings.TrimPrefix(params["--name"], "*.")
	alias := params["--alias"]
	endpoint, err := netip.ParseAddrPort(params["--server"])
	if err != nil || endpoint.String() != params["--server"] || endpoint.Port() < 1024 ||
		(endpoint.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) && endpoint.Addr() != netip.IPv6Loopback()) ||
		!acmeLocalDNSHost(name) || !acmeLocalDNSHost(strings.TrimPrefix(alias, "_acme-challenge.")) {
		return errACMEDNSCheckUsage
	}
	owner := "_acme-challenge." + name
	n, err1 := dnsmessage.NewName(owner + ".")
	want, err2 := dnsmessage.NewName(alias + ".")
	if err1 != nil || err2 != nil || n == want {
		return errACMEDNSCheckUsage
	}
	var tx [2]byte
	_, _ = rand.Read(tx[:])
	id := binary.BigEndian.Uint16(tx[:])
	question := dnsmessage.Question{Name: n, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{question}}
	raw, err := query.Pack()
	if err != nil {
		return errACMEDNSCheckDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", endpoint.String())
	if err != nil {
		return errACMEDNSCheckDenied
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return errACMEDNSCheckDenied
	}
	if n, e := c.Write(raw); e != nil || n != len(raw) {
		return errACMEDNSCheckDenied
	}
	b := make([]byte, 513)
	read, err := c.Read(b)
	if err != nil || read > 512 || ctx.Err() != nil {
		return errACMEDNSCheckDenied
	}
	var reply dnsmessage.Message
	if reply.Unpack(b[:read]) != nil || reply.ID != id || !reply.Response || !reply.Authoritative || reply.Truncated ||
		reply.OpCode != 0 || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || len(reply.Answers) != 1 ||
		len(reply.Authorities) != 0 || len(reply.Additionals) != 0 {
		return errACMEDNSCheckDenied
	}
	q, a := reply.Questions[0], reply.Answers[0]
	cname, ok := a.Body.(*dnsmessage.CNAMEResource)
	if !strings.EqualFold(q.Name.String(), n.String()) || q.Type != question.Type || q.Class != question.Class ||
		!strings.EqualFold(a.Header.Name.String(), n.String()) || a.Header.Type != dnsmessage.TypeCNAME ||
		a.Header.Class != dnsmessage.ClassINET || !ok || !strings.EqualFold(cname.CNAME.String(), want.String()) {
		return errACMEDNSCheckDenied
	}
	return json.NewEncoder(out).Encode(struct {
		Scope string `json:"scope"`
		Name  string `json:"name"`
		Owner string `json:"owner"`
		Alias string `json:"alias"`
	}{"loopback-authoritative", params["--name"], owner, alias})
}
