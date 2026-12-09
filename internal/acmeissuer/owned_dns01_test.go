package acmeissuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type wireDNSFixture struct {
	t                                                                              *testing.T
	mu                                                                             sync.Mutex
	profile                                                                        OwnedDNS01Profile
	name, owner, alias, zone, key                                                  string
	rrset                                                                          map[string][]string
	txtTTL                                                                         uint32
	dropAdd, dropDelete, omitWildcard, forceWildcard, aliasDrift, addForeignOnRead bool
	aliasQueries, aliasDriftAt, aliasDriftAfterChanges                             int
	additions, deletions, changes                                                  int
}

func newWireDNSFixture(t *testing.T, name string) *wireDNSFixture {
	t.Helper()
	return newWireDNSFixtureAt(t, name, "127.0.0.1:0")
}

func newWireDNSFixtureAt(t *testing.T, name, bind string) *wireDNSFixture {
	t.Helper()
	listener, e := net.Listen("tcp", bind)
	if e != nil {
		t.Fatal(e)
	}
	secret := make([]byte, 32)
	if _, e = rand.Read(secret); e != nil {
		t.Fatal(e)
	}
	p := OwnedDNS01Profile{Name: name, Alias: "_acme-challenge.auth.zone.test", Zone: "zone.test", Address: listener.Addr().String(),
		TSIGName: "key.zone.test", TSIGSecret: base64.StdEncoding.EncodeToString(secret)}
	d := &wireDNSFixture{t: t, profile: p, name: name, owner: dns.Fqdn("_acme-challenge." + strings.TrimPrefix(name, "*.")),
		alias: dns.Fqdn(p.Alias), zone: dns.Fqdn(p.Zone), key: dns.Fqdn(p.TSIGName),
		txtTTL: 60, rrset: map[string][]string{`["seed","-unrelated"]`: {"seed", "-unrelated"}}}
	ready := make(chan struct{})
	s := &dns.Server{Listener: listener, Net: "tcp", TsigSecret: map[string]string{d.key: p.TSIGSecret},
		NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(d.serve),
		MsgAcceptFunc: func(h dns.Header) dns.MsgAcceptAction {
			if int(h.Bits>>11)&15 == dns.OpcodeUpdate && h.Bits&0x8000 == 0 {
				if h.Qdcount == 1 && h.Ancount <= 16 && h.Nscount == 1 && h.Arcount == 1 {
					return dns.MsgAccept
				}
				return dns.MsgReject
			}
			return dns.DefaultMsgAcceptFunc(h)
		}}
	go func() { _ = s.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("DNS listener not ready")
	}
	t.Cleanup(func() { _ = s.Shutdown() })
	return d
}

func dnsFixtureKey(parts []string) string { b, _ := json.Marshal(parts); return string(b) }
func (d *wireDNSFixture) serve(w dns.ResponseWriter, m *dns.Msg) {
	d.mu.Lock()
	defer d.mu.Unlock()
	res := new(dns.Msg).SetReply(m)
	res.Authoritative = true
	if sig := m.IsTsig(); sig != nil {
		if w.TsigStatus() != nil || sig.Hdr.Name != d.key || sig.Algorithm != dns.HmacSHA256 {
			d.t.Error("bad update signature")
			return
		}
		res.SetTsig(d.key, dns.HmacSHA256, 60, time.Now().Unix())
	}
	finish := func() {
		if e := w.WriteMsg(res); e != nil {
			d.t.Error(e)
		}
	}
	if len(m.Question) != 1 {
		d.t.Error("unexpected DNS question")
		return
	}
	q := m.Question[0]
	if m.Opcode == dns.OpcodeQuery {
		if m.RecursionDesired || q.Qclass != dns.ClassINET {
			d.t.Error("query not bound")
			return
		}
		switch {
		case q.Name == d.owner && q.Qtype == dns.TypeCNAME:
			d.aliasQueries++
			alias := d.alias
			if d.aliasDrift || d.aliasDriftAt > 0 && d.aliasQueries >= d.aliasDriftAt ||
				d.aliasDriftAfterChanges > 0 && d.changes >= d.aliasDriftAfterChanges {
				alias = "_acme-challenge.changed.zone.test."
			}
			res.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: d.owner, Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 60}, Target: alias}}
		case q.Name == d.alias && q.Qtype == dns.TypeTXT:
			for _, t := range d.rrset {
				res.Answer = append(res.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: d.alias, Class: dns.ClassINET, Rrtype: dns.TypeTXT, Ttl: d.txtTTL}, Txt: t})
			}
			if d.addForeignOnRead {
				d.addForeignOnRead = false
				newTXT := []string{"external", "concurrent"}
				d.rrset[dnsFixtureKey(newTXT)] = newTXT
			}
		default:
			d.t.Error("query out of scope")
			return
		}
		finish()
		return
	}
	if m.Opcode != dns.OpcodeUpdate || m.IsTsig() == nil || q.Name != d.zone || q.Qtype != dns.TypeSOA || q.Qclass != dns.ClassINET || len(m.Ns) != 1 {
		d.t.Error("update out of scope")
		return
	}
	seen := map[string]bool{}
	if len(d.rrset) == 0 && len(m.Answer) == 1 && m.Answer[0].Header().Class == dns.ClassNONE {
		if h := m.Answer[0].Header(); h.Name != d.alias || h.Rrtype != dns.TypeTXT || h.Ttl != 0 {
			d.t.Error("empty prerequisite mismatch")
			return
		}
	} else {
		for _, a := range m.Answer {
			r, ok := a.(*dns.TXT)
			if !ok || r.Hdr.Name != d.alias || r.Hdr.Class != dns.ClassINET || r.Hdr.Ttl != 0 {
				d.t.Error("not a value-dependent TXT prerequisite")
				return
			}
			seen[dnsFixtureKey(r.Txt)] = true
		}
		identical := len(seen) == len(d.rrset)
		for k := range d.rrset {
			identical = identical && seen[k]
		}
		if !identical {
			res.Rcode = dns.RcodeNXRrset
			finish()
			return
		}
	}
	rr, ok := m.Ns[0].(*dns.TXT)
	if !ok || rr.Hdr.Name != d.alias || len(rr.Txt) != 1 {
		d.t.Error("not one target TXT value")
		return
	}
	proof, e := base64.RawURLEncoding.Strict().DecodeString(rr.Txt[0])
	if e != nil || len(proof) != 32 {
		d.t.Error("not valid key authorization proof")
		return
	}
	k := dnsFixtureKey(rr.Txt)
	switch {
	case rr.Hdr.Class == dns.ClassINET:
		d.txtTTL = rr.Hdr.Ttl
		if _, exists := d.rrset[k]; exists {
			d.t.Error("duplicate proof")
			return
		}
		d.additions++
		d.rrset[k] = append([]string(nil), rr.Txt...)
		d.changes++
		if d.dropAdd {
			_ = w.Close()
			return
		}
	case rr.Hdr.Class == dns.ClassNONE && rr.Hdr.Ttl == 0:
		if _, exists := d.rrset[k]; !exists {
			d.t.Error("removal did not own exact value")
			return
		}
		d.deletions++
		delete(d.rrset, k)
		d.changes++
		if d.dropDelete {
			_ = w.Close()
			return
		}
	default:
		d.t.Error("unsafe update class")
		return
	}
	finish()
}

func (d *wireDNSFixture) caProof(want string) bool {
	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	m := new(dns.Msg).SetQuestion(d.owner, dns.TypeCNAME)
	m.RecursionDesired = false
	c, _, e := client.Exchange(m, d.profile.Address)
	if e != nil || !c.Authoritative || len(c.Answer) != 1 {
		return false
	}
	alias, ok := c.Answer[0].(*dns.CNAME)
	if !ok || alias.Target != d.alias {
		return false
	}
	m = new(dns.Msg).SetQuestion(alias.Target, dns.TypeTXT)
	m.RecursionDesired = false
	r, _, e := client.Exchange(m, d.profile.Address)
	if e != nil || !r.Authoritative {
		return false
	}
	for _, a := range r.Answer {
		if txt, ok := a.(*dns.TXT); ok && strings.Join(txt.Txt, "") == want {
			return true
		}
	}
	return false
}

func (d *wireDNSFixture) readback() (int, int, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var rr []string
	for _, parts := range d.rrset {
		rr = append(rr, strings.Join(parts, ""))
	}
	sort.Strings(rr)
	return d.additions, d.deletions, rr
}

func dnsHandshake(t *testing.T, chain [][]byte, k *ecdsa.PrivateKey, roots *x509.CertPool, name string, expected ...string) {
	t.Helper()
	host := name
	if strings.HasPrefix(name, "*.") {
		host = "client." + strings.TrimPrefix(name, "*.")
	}
	s, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: k}}, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	done := make(chan error, 1)
	go func() {
		c, e := s.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		done <- c.(*tls.Conn).Handshake()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	client, e := d.DialContext(ctx, "tcp", s.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	peer := client.(*tls.Conn).ConnectionState().PeerCertificates[0]
	if len(expected) == 0 {
		expected = []string{name}
	}
	if len(expected) == 1 && strings.HasPrefix(name, "*.") && peer.VerifyHostname(strings.TrimPrefix(name, "*.")) == nil {
		t.Fatal("wildcard must not cover the bare name")
	}
	if !slices.Equal(peer.DNSNames, expected) || !bytes.Equal(peer.Raw, chain[0]) {
		t.Fatal("not exact issued leaf")
	}
}

func TestOwnedDNS01NetworkIssuance(t *testing.T) {
	for _, test := range []struct {
		name, host, mode string
		writes, deletes  int
	}{
		{"exact", "owned.test", "ok", 1, 1},
		{"wildcard", "*.owned.test", "ok", 1, 1},
		{"mismatched-wildcard", "*.owned.test", "omit-wild", 0, 0},
		{"base-with-wildcard-bit", "owned.test", "bad-wild", 0, 0},
		{"no-alias", "owned.test", "drift", 0, 0},
		{"uncertain-add", "owned.test", "lost", 1, 0},
		{"uncertain-delete", "owned.test", "lost-delete", 1, 1},
		{"alias-drift-before-write", "owned.test", "late-drift", 0, 0},
		{"concurrent-other-value", "owned.test", "race", 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := newWireDNSFixture(t, test.host)
			d.mu.Lock()
			d.dropAdd = test.mode == "lost"
			d.dropDelete = test.mode == "lost-delete"
			if test.mode == "late-drift" {
				d.aliasDriftAt = 3
			}
			d.aliasDrift = test.mode == "drift"
			d.omitWildcard = test.mode == "omit-wild"
			d.forceWildcard = test.mode == "bad-wild"
			d.addForeignOnRead = test.mode == "race"
			d.mu.Unlock()
			b := NewBroker()
			f := fixture(t, b)
			f.mu.Lock()
			f.dns01 = d
			f.mu.Unlock()
			j := &memoryJournal{}
			o := options(t, f, b, &allowAuthority{}, j)
			var e error
			o.DNS01, e = NewOwnedDNS01(d.profile)
			if e != nil {
				t.Fatal(e)
			}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			req := Request{ID: "owned-dns-proof", Binding: Binding{Owner: "owner", Session: "session", Revision: 1}, Names: []string{test.host}, LeafKey: key(t)}
			got, e := c.Issue(context.Background(), req)
			if test.mode == "ok" {
				if e != nil {
					t.Fatal(e)
				}
				dnsHandshake(t, got.Chain, req.LeafKey.(*ecdsa.PrivateKey), f.issuerRoots, test.host)
				var phases []string
				for _, rec := range j.records {
					phases = append(phases, rec.Phase)
				}
				if !reflect.DeepEqual(phases, []string{"intent", "dns-add-intent", "dns-active", "dns-delete-intent", "dns-clean", "issued"}) {
					t.Fatal(phases)
				}
			} else {
				if e == nil || len(got.Chain) != 0 {
					t.Fatal("unsafe certificate admitted")
				}
				if test.mode == "drift" && (f.posts != 0 || len(j.records) != 0) {
					t.Fatal("contacted CA before alias proof")
				}
				if (test.mode == "lost" || test.mode == "lost-delete") && (!errors.Is(e, ErrUnknown) || j.records[len(j.records)-1].Phase != "unknown") {
					t.Fatal("uncertain mutation not fenced")
				}
				if test.mode != "drift" {
					req.ID = "different-run"
					if _, err := c.Issue(context.Background(), req); err == nil || f.orders != 1 {
						t.Fatal("replayed uncertain order")
					}
				}
			}
			add, del, remaining := d.readback()
			if add != test.writes || del != test.deletes || !slices.Contains(remaining, "seed-unrelated") ||
				test.mode == "ok" && len(remaining) != 1 || test.mode == "race" && !slices.Contains(remaining, "externalconcurrent") {
				t.Fatal(add, del, remaining)
			}
		})
	}
}

// This gate runs the shipped entry point and then uses its actual emitted
// candidate on a new TLS listener. In normal suite runs it is opted into by
// supplying an already built exact native Happy program.
func TestOwnedDNS01BuiltHappyWitness(t *testing.T) {
	bin := os.Getenv("HAPPY_DNS01_WITNESS_BIN")
	if bin == "" {
		t.Skip("exact built Happy witness not requested")
	}
	for _, name := range []string{"owned.test", "*.owned.test"} {
		t.Run(name, func(t *testing.T) { verifyBuiltHappyOwnedDNS01(t, bin, name) })
	}
}

func verifyBuiltHappyOwnedDNS01(t *testing.T, bin, name string) {
	t.Helper()
	d := newWireDNSFixture(t, name)
	f := fixture(t, NewBroker())
	f.mu.Lock()
	f.dns01 = d
	f.mu.Unlock()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	account, leaf := key(t), key(t)
	keyPEM := func(k *ecdsa.PrivateKey) string {
		der, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	certPEM := func(cert *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	profile := map[string]any{"version": 1, "name": d.name, "alias": d.profile.Alias, "zone": d.profile.Zone,
		"address": d.profile.Address, "tsigName": d.profile.TSIGName, "tsigSecret": d.profile.TSIGSecret,
		"directory": f.url("directory"), "caAddress": strings.TrimPrefix(f.server.URL, "https://"),
		"transportRootPEM": certPEM(f.server.Certificate()), "issuerRootPEM": certPEM(f.root),
		"accountKeyPEM": keyPEM(account), "leafKeyPEM": keyPEM(leaf)}
	raw, e := json.MarshalIndent(profile, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "profile.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	command := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, bin, args...).CombinedOutput()
	}
	if _, e = command("acme-dns-issue", "--profile", path); e == nil || f.posts != 0 {
		t.Fatal("mutated without explicit apply")
	}
	out, e := command("acme-dns-issue", "--profile", path, "--apply")
	if e != nil {
		t.Fatalf("actual Happy DNS-01 command: %v %s", e, out)
	}
	var receipt struct{ State, Certificate, Fingerprint string }
	if json.Unmarshal(out, &receipt) != nil || receipt.State != "issued_not_installed" || receipt.Certificate != "dns01-chain.pem" || receipt.Fingerprint == "" {
		t.Fatal("invalid candidate receipt")
	}
	data, e := os.ReadFile(filepath.Join(dir, receipt.Certificate))
	if e != nil {
		t.Fatal(e)
	}
	candidate := append([]byte(nil), data...)
	var chain [][]byte
	for len(data) > 0 {
		next, rest := pem.Decode(data)
		if next == nil || next.Type != "CERTIFICATE" {
			t.Fatal("invalid certificate output")
		}
		chain = append(chain, next.Bytes)
		data = rest
	}
	digest := sha256.Sum256(chain[0])
	if receipt.Fingerprint != hex.EncodeToString(digest[:]) {
		t.Fatal("receipt leaf mismatch")
	}
	dnsHandshake(t, chain, leaf, f.issuerRoots, d.name)
	if !strings.HasPrefix(name, "*.") {
		witnessHappyServesCandidate(t, bin, name, candidate, keyPEM(leaf), chain[0], f.issuerRoots)
	}
	attest, e := os.Open(filepath.Join(dir, "dns01-operation.jsonl"))
	if e != nil {
		t.Fatal(e)
	}
	defer attest.Close()
	var phase []string
	decoder := json.NewDecoder(attest)
	for {
		var row Record
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		phase = append(phase, row.Phase)
	}
	if !slices.Equal(phase, []string{"intent", "dns-add-intent", "dns-active", "dns-delete-intent", "dns-clean", "issued"}) {
		t.Fatal(phase)
	}
	if _, e = command("acme-dns-issue", "--profile", path, "--apply"); e == nil || f.orders != 1 {
		t.Fatal("one-shot journal failed to fence replay")
	}
	a, dels, values := d.readback()
	if a != 1 || dels != 1 || !slices.Equal(values, []string{"seed-unrelated"}) {
		t.Fatal("unexpected DNS mutations")
	}
}

func witnessHappyServesCandidate(t *testing.T, bin, host string, chain []byte, key string, leaf []byte, roots *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "management-tls.json")
	tlsInput, e := json.Marshal(map[string]string{"certificatePEM": string(chain), "privateKeyPEM": key})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, tlsInput, 0600); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "https://" + net.JoinHostPort(host, port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--data="+dir, "--listen="+bind, "--management-origin="+origin, "--management-tls-input="+path)
	log, e := os.Create(filepath.Join(dir, "startup.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(time.Second):
			cancel()
			<-done
		}
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != net.JoinHostPort(host, port) {
				return nil, errors.New("unexpected native listener address")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	for ctx.Err() == nil {
		reply, e := client.Get(origin + "/health/ready")
		if e == nil {
			reply.Body.Close()
			if reply.StatusCode != 200 || reply.TLS == nil || len(reply.TLS.PeerCertificates) == 0 ||
				!bytes.Equal(reply.TLS.PeerCertificates[0].Raw, leaf) {
				t.Fatal("native Happy did not serve the exact issued leaf")
			}
			t.Log("native Happy HTTPS served the exact DNS-01-issued certificate")
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	output, _ := os.ReadFile(log.Name())
	t.Fatal("native Happy HTTPS did not activate the candidate", string(output))
}

func TestOwnedDNS01PreservesSharedTXTCachePolicy(t *testing.T) {
	fixture := newWireDNSFixture(t, "happy.test")
	fixture.mu.Lock()
	fixture.txtTTL = 900
	fixture.mu.Unlock()
	scope, err := NewOwnedDNS01(fixture.profile)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	proof := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	check := func() error { return nil }
	if err := scope.mutate(ctx, proof, true, check); err != nil {
		t.Fatal(err)
	}
	verify := func(want int) {
		t.Helper()
		r, err := scope.query(ctx, scope.alias, dns.TypeTXT)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Answer) != want {
			t.Fatalf("TXT count = %d, want %d", len(r.Answer), want)
		}
		for _, rr := range r.Answer {
			if got := rr.Header().Ttl; got != 900 {
				t.Errorf("shared TXT cache TTL = %d, want existing 900", got)
			}
		}
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		if !slices.Equal(fixture.rrset[`["seed","-unrelated"]`], []string{"seed", "-unrelated"}) {
			t.Error("existing multi-chunk TXT changed")
		}
	}
	verify(2)
	if err := scope.mutate(ctx, proof, false, check); err != nil {
		t.Fatal(err)
	}
	verify(1)
}
