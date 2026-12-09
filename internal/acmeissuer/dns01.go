package acmeissuer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
)

// OwnedDNS01Profile is an explicit one-name test/development capability. Its
// authenticated primary must be on a fixed loopback socket and enforce the
// same exact TXT-only update grant on its TSIG key.
type OwnedDNS01Profile struct {
	Name       string `json:"name"`
	Pair       bool   `json:"pair,omitempty"`
	Alias      string `json:"alias"`
	Zone       string `json:"zone"`
	Address    string `json:"address"`
	TSIGName   string `json:"tsigName"`
	TSIGSecret string `json:"tsigSecret"`
}

func (p OwnedDNS01Profile) String() string               { return "[private owned DNS-01 profile]" }
func (p OwnedDNS01Profile) GoString() string             { return p.String() }
func (p OwnedDNS01Profile) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

type OwnedDNS01 struct {
	name, owner, alias, zone, address, keyName, secret, binding string
	pair                                                        bool
	private                                                     *ownedPrivateDNS01Scope
}

func ownedTestName(n string) bool {
	return len(n) <= 237 && strings.HasSuffix(n, ".test") && namesValid([]string{n})
}

func NewOwnedDNS01(p OwnedDNS01Profile) (*OwnedDNS01, error) {
	return newOwnedDNS01(p, nil)
}

func newOwnedDNS01(p OwnedDNS01Profile, scope *ownedPrivateDNS01Scope) (*OwnedDNS01, error) {
	base := strings.TrimPrefix(p.Name, "*.")
	address, err := netip.ParseAddrPort(p.Address)
	secret, keyErr := base64.StdEncoding.Strict().DecodeString(p.TSIGSecret)
	defer clear(secret)
	if !ownedTestName(base) || p.Pair && p.Name != base || !ownedTestName(p.Zone) || !strings.HasPrefix(p.Alias, "_acme-challenge.") ||
		!ownedTestName(strings.TrimPrefix(p.Alias, "_acme-challenge.")) ||
		!strings.HasSuffix(p.Alias, "."+p.Zone) || p.Alias == "_acme-challenge."+base || !ownedTestName(p.TSIGName) ||
		err != nil || address.String() != p.Address || address.Port() < 1024 ||
		(scope == nil && address.Addr() != netip.MustParseAddr("127.0.0.1") && address.Addr() != netip.IPv6Loopback()) ||
		keyErr != nil || len(secret) < 32 || len(secret) > 64 || base64.StdEncoding.EncodeToString(secret) != p.TSIGSecret {
		return nil, ErrDenied
	}
	components := []string{p.Name, p.Alias, p.Zone, p.Address, p.TSIGName, p.TSIGSecret}
	if p.Pair {
		components = append(components, "apex+wildcard")
	}
	if scope != nil {
		components = append(components, "private-renewal-v1", scope.directory, scope.ca, scope.network.String(), scope.management.String())
	}
	identity, _ := json.Marshal(components)
	sum := sha256.Sum256(identity)
	clear(identity)
	return &OwnedDNS01{name: p.Name, owner: dns.Fqdn("_acme-challenge." + base), alias: dns.Fqdn(p.Alias),
		zone: dns.Fqdn(p.Zone), address: p.Address, keyName: dns.Fqdn(p.TSIGName),
		secret: p.TSIGSecret, binding: hex.EncodeToString(sum[:]), pair: p.Pair, private: scope}, nil
}

func (d *OwnedDNS01) String() string               { return "[private owned DNS-01 capability]" }
func (d *OwnedDNS01) GoString() string             { return d.String() }
func (d *OwnedDNS01) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }
func (d *OwnedDNS01) Binding() string {
	if d == nil {
		return ""
	}
	return d.binding
}

// Names returns the exact canonical SANs admitted by this TXT scope.
func (d *OwnedDNS01) Names() []string {
	if d == nil {
		return nil
	}
	if d.pair {
		return []string{"*." + d.name, d.name}
	}
	return []string{d.name}
}

func validOwnedDNS01Pair(names []string) bool {
	return len(names) == 2 && ownedTestName(names[1]) && names[0] == "*."+names[1]
}

func (d *OwnedDNS01) accepts(names []string) bool {
	return slices.Equal(d.Names(), names)
}

func (d *OwnedDNS01) exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if ctx.Err() != nil {
		return nil, ErrDenied
	}
	msg.SetTsig(d.keyName, dns.HmacSHA256, 60, time.Now().Unix())
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second, TsigSecret: map[string]string{d.keyName: d.secret}}
	r, _, e := client.ExchangeContext(ctx, msg, d.address)
	if e != nil || r == nil || ctx.Err() != nil || !r.Response || r.Id != msg.Id || r.Opcode != msg.Opcode ||
		r.Truncated || len(r.Extra) != 1 || r.IsTsig() == nil {
		return nil, ErrUnknown
	}
	sig := r.IsTsig()
	if sig.Hdr.Name != d.keyName || sig.Algorithm != dns.HmacSHA256 || sig.OrigId != msg.Id || sig.Error != 0 {
		return nil, ErrUnknown
	}
	return r, nil
}

func (d *OwnedDNS01) query(ctx context.Context, name string, typ uint16) (*dns.Msg, error) {
	m := new(dns.Msg).SetQuestion(name, typ)
	m.RecursionDesired = false
	r, e := d.exchange(ctx, m)
	if e != nil || !r.Authoritative || !slices.Equal(r.Question, m.Question) ||
		(r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError) || len(r.Ns) > 1 {
		return nil, ErrDenied
	}
	return r, nil
}

func (d *OwnedDNS01) confirmAlias(ctx context.Context) error {
	r, e := d.query(ctx, d.owner, dns.TypeCNAME)
	if e != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		return ErrDenied
	}
	c, ok := r.Answer[0].(*dns.CNAME)
	if !ok || c.Hdr.Name != d.owner || c.Hdr.Class != dns.ClassINET || c.Target != d.alias {
		return ErrDenied
	}
	return nil
}

type ownedTXT struct {
	parts []string
	key   string
	ttl   uint32
}

func snapshotTXT(parts []string) ownedTXT {
	raw, _ := json.Marshal(parts)
	return ownedTXT{parts: append([]string(nil), parts...), key: string(raw)}
}

func (d *OwnedDNS01) readTXT(ctx context.Context) ([]ownedTXT, error) {
	r, e := d.query(ctx, d.alias, dns.TypeTXT)
	if e != nil || len(r.Answer) > 16 || r.Rcode == dns.RcodeNameError && len(r.Answer) != 0 {
		return nil, ErrDenied
	}
	if len(r.Ns) == 1 {
		soa, ok := r.Ns[0].(*dns.SOA)
		if !ok || soa.Hdr.Name != d.zone || soa.Hdr.Class != dns.ClassINET {
			return nil, ErrDenied
		}
	}
	out := make([]ownedTXT, 0, len(r.Answer))
	seen := make(map[string]bool, len(r.Answer))
	for _, a := range r.Answer {
		x, ok := a.(*dns.TXT)
		if !ok || x.Hdr.Name != d.alias || x.Hdr.Class != dns.ClassINET || len(x.Txt) == 0 || len(x.Txt) > 8 {
			return nil, ErrDenied
		}
		for _, chunk := range x.Txt {
			// Bound and preserve the actual presentation bytes. Reject invalid UTF-8
			// rather than let JSON normalize different binary RDATA to one key.
			if len(chunk) > 255 {
				return nil, ErrDenied
			}
			for _, b := range []byte(chunk) {
				if b < 0x20 || b >= 0x7f || b == 0x5c {
					return nil, ErrDenied
				}
			}
		}
		item := snapshotTXT(x.Txt)
		item.ttl = x.Hdr.Ttl
		if len(out) > 0 && out[0].ttl != item.ttl {
			return nil, ErrDenied
		}
		if seen[item.key] {
			return nil, ErrDenied
		}
		seen[item.key] = true
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

func (d *OwnedDNS01) rr(parts []string) dns.RR {
	return &dns.TXT{Hdr: dns.RR_Header{Name: d.alias, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: append([]string(nil), parts...)}
}

func (d *OwnedDNS01) mutate(ctx context.Context, value string, adding bool, check func() error) error {
	raw, e := base64.RawURLEncoding.Strict().DecodeString(value)
	if e != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != value || check() != nil || d.confirmAlias(ctx) != nil {
		return ErrDenied
	}
	old, e := d.readTXT(ctx)
	if e != nil {
		return ErrDenied
	}
	found := false
	original := make([]dns.RR, 0, len(old))
	want := make([]string, 0, len(old)+1)
	owned := snapshotTXT([]string{value})
	for _, item := range old {
		original = append(original, d.rr(item.parts))
		if strings.Join(item.parts, "") == value {
			if item.key != owned.key || adding || found {
				return ErrDenied
			}
			found = true
			continue
		}
		want = append(want, item.key)
	}
	if !adding && !found || adding && len(old) >= 16 {
		return ErrDenied
	}
	msg := new(dns.Msg).SetUpdate(d.zone)
	item := d.rr(owned.parts)
	if len(original) == 0 {
		msg.RRsetNotUsed([]dns.RR{item})
	} else {
		msg.Used(original)
	}
	if adding {
		// DNS UPDATE may apply this TTL to the whole existing RRset, not just
		// our challenge value. Preserve its authoritative cache policy.
		if len(old) != 0 {
			item.Header().Ttl = old[0].ttl
		}
		msg.Insert([]dns.RR{item})
		want = append(want, owned.key)
	} else {
		msg.Remove([]dns.RR{item})
	}
	if check() != nil || d.confirmAlias(ctx) != nil || check() != nil {
		return ErrDenied
	}
	reply, e := d.exchange(ctx, msg)
	if e != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 0 || len(reply.Ns) != 0 ||
		len(reply.Question) > 1 || len(reply.Question) == 1 && !slices.Equal(reply.Question, msg.Question) {
		return ErrUnknown
	}
	fresh, e := d.readTXT(ctx)
	actual := make([]string, 0, len(fresh))
	for _, x := range fresh {
		actual = append(actual, x.key)
	}
	sort.Strings(want)
	if e != nil || !slices.Equal(want, actual) || check() != nil {
		return ErrUnknown
	}
	return nil
}

func authorizationNameMatches(wanted, got string, wildcard, dnsMode bool) bool {
	if dnsMode && strings.HasPrefix(wanted, "*.") {
		return wildcard && strings.TrimPrefix(wanted, "*.") == got
	}
	return !wildcard && wanted != "" && wanted == got
}

func (g *guardedTransport) challengeType() string {
	if g.dns01 {
		return "dns-01"
	}
	return "http-01"
}

func (g *guardedTransport) authorizationMatches(wanted, got string, raw []byte) bool {
	wild := string(raw) == "true"
	if g.dns01 && len(raw) != 0 && string(raw) != "true" && string(raw) != "false" {
		return false
	}
	return authorizationNameMatches(wanted, got, wild, g.dns01)
}

func (c *Controller) completeOwnedDNS01(ctx context.Context, client *acme.Client, check func() error,
	record *Record, challenge *acme.Challenge, authURL, name, value string) error {
	phase := func(next string) error {
		record.Phase = next
		record.DNS01Value = value
		if c.o.DNS01.pair {
			record.DNS01Name = name
		}
		if check() != nil || c.o.Journal.Save(ctx, *record) != nil || check() != nil {
			return ErrUnknown
		}
		return nil
	}
	if phase("dns-add-intent") != nil || c.o.DNS01.mutate(ctx, value, true, check) != nil || phase("dns-active") != nil {
		return ErrUnknown
	}
	if _, e := client.Accept(ctx, challenge); e != nil {
		return ErrUnknown
	}
	a, e := client.WaitAuthorization(ctx, authURL)
	if e != nil || a == nil || a.Status != acme.StatusValid || a.Identifier.Type != "dns" ||
		!authorizationNameMatches(name, a.Identifier.Value, a.Wildcard, true) {
		return ErrUnknown
	}
	if phase("dns-delete-intent") != nil || c.o.DNS01.mutate(ctx, value, false, check) != nil || phase("dns-clean") != nil {
		return ErrUnknown
	}
	record.DNS01Value, record.DNS01Name = "", ""
	return nil
}
