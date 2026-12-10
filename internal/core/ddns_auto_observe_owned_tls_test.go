//go:build happy_owned_tls_test

package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAutoDNSOwnedTLSReadOnlyDispatch(t *testing.T) {
	g, p, _, q, _ := autoPreviewFixture(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(202), DNSNames: []string{"api.cloudflare.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	zone, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	dn := dns.Fqdn(q.Target.RecordName)
	authoritative := &dns.Server{PacketConn: zone, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		ans := new(dns.Msg)
		ans.SetReply(r)
		ans.Authoritative = true
		if len(r.Question) == 1 && r.Question[0].Name == dn && r.Question[0].Qtype == dns.TypeA {
			ans.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: dn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(1, 1, 1, 1)}}
		}
		_ = w.WriteMsg(ans)
	})}
	started := make(chan struct{})
	authoritative.NotifyStartedFunc = func() { close(started) }
	go func() { _ = authoritative.ActivateAndServe() }()
	<-started
	defer authoritative.Shutdown()
	query := func() (string, error) {
		ask := new(dns.Msg)
		ask.SetQuestion(dn, dns.TypeA)
		reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(ask, zone.LocalAddr().String())
		if err != nil {
			return "", err
		}
		if !reply.Authoritative || len(reply.Answer) != 1 {
			return "", fmt.Errorf("invalid owned authoritative answer")
		}
		record, ok := reply.Answer[0].(*dns.A)
		if !ok {
			return "", fmt.Errorf("wrong owned record family")
		}
		return record.A.String(), nil
	}
	if got, err := query(); err != nil || got != "1.1.1.1" {
		t.Fatal("initial DNS", got, err)
	}
	var reads, writes atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" || r.Method == "PUT" || r.Method == "POST" || r.Method == "DELETE" {
			writes.Add(1)
		}
		if r.Method != "GET" || r.Host != "api.cloudflare.com" || r.TLS == nil || r.TLS.ServerName != "api.cloudflare.com" || r.URL.Path != "/client/v4/zones/"+q.Target.ZoneID+"/dns_records/"+q.Target.RecordID || r.Header.Get("Authorization") != "Bearer "+dnsSyntheticToken {
			t.Error("wrong method, origin, or scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reads.Add(1)
		payload, err := query()
		if err != nil {
			http.Error(w, "fixture DNS", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"success":true,"errors":[],"messages":[],"result":{"id":"%s","name":"%s","type":"A","content":"%s","proxied":false,"ttl":300}}`, q.Target.RecordID, q.Target.RecordName, payload)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	c, e := LoadOwnedCloudflareDNSCredentialsForTest(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)), srv.Listener.Addr().String(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	g.mu.Lock()
	g.cloudflareDNS.credentials = c
	g.mu.Unlock()
	review, e := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
	if e != nil {
		t.Fatal(e)
	}
	due, e := g.confirmAutoDDNSRearm(p, review)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return due }
	token, e := g.reserveAutoDDNSDue(p, q.ID)
	if e != nil || token == nil {
		t.Fatal(token, e)
	}
	observed := &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	if e = g.observeAutoDDNSReserved(context.Background(), p, token, observed); e != nil {
		t.Fatal(e)
	}
	if e = g.observeAutoDDNSReserved(context.Background(), p, token, observed); e == nil {
		t.Fatal("duplicate worked")
	}
	if got, err := query(); err != nil || got != "1.1.1.1" {
		t.Fatal("DNS changed", got, err)
	}
	if reads.Load() != 1 || writes.Load() != 0 || observed.calls != 1 {
		t.Fatal("one GET only", reads.Load(), writes.Load(), observed.calls)
	}
	v, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	if v.known[token.run.ID].Code != "auto_write_requires_review" || v.policies[0].Counters.WritesTotal != 0 {
		t.Fatal("unreviewed change granted")
	}
	// No other network was needed; the only Cloudflare HTTPS traffic was bound
	// by the test bridge to this loopback TLS listener.
	if !strings.HasPrefix(srv.Listener.Addr().String(), "127.0.0.1:") {
		t.Fatal("unexpected independent test bind")
	}
}
