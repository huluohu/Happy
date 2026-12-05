package publicipdiscovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func owned(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(42), DNSNames: []string{"api.ipify.org", "api6.ipify.org"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	s.Config.ReadTimeout = time.Second
	s.StartTLS()
	t.Cleanup(s.Close)
	c := New()
	tr := c.state.http.Transport.(*http.Transport).Clone()
	parsed, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "api.ipify.org:443" && address != "api6.ipify.org:443" {
			t.Error("nonofficial dial")
			return nil, ErrUnavailable
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
	}
	c.state.http.Transport = tr
	t.Cleanup(c.Close)
	return c, s
}
func TestOwnedTLSFixedFamilyAndFreshConnections(t *testing.T) {
	for _, f := range []Family{IPv4, IPv6} {
		t.Run(string(f), func(t *testing.T) {
			host, address := "api.ipify.org", "8.8.8.8"
			if f == IPv6 {
				host, address = "api6.ipify.org", "2606:4700:4700::1111"
			}
			var requests atomic.Int32
			seen := map[string]bool{}
			var seenMu sync.Mutex
			c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				seenMu.Lock()
				seen[r.RemoteAddr] = true
				seenMu.Unlock()
				if r.Host != host || r.TLS.ServerName != host || r.Method != "GET" || r.URL.Path != "/" || r.URL.RawQuery != "format=json" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || !r.Close || r.ProtoMajor != 1 {
					t.Error("fixed credential-free wire violated")
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				io.WriteString(w, `{"ip":"`+address+`"}`)
			})
			for i := 0; i < 2; i++ {
				o, e := c.Read(context.Background(), f)
				if e != nil || o.Address != address || o.Family != f {
					t.Fatalf("valid observation rejected: %v", e)
				}
			}
			seenMu.Lock()
			nSeen := len(seen)
			seenMu.Unlock()
			if requests.Load() != 2 || nSeen != 2 {
				t.Fatal("GET missing/retried or connection reused")
			}
		})
	}
}
func TestStrictResponsesNoFallback(t *testing.T) {
	for i, body := range []string{`{"ip":"10.0.0.1"}`, `{"ip":"2001:db8::1"}`, `{"ip":"8.8.8.8","ip":"1.1.1.1"}`, `{"ip":"8.8.8.8","\u0069p":"1.1.1.1"}`, `{"ip":null}`, `{"ip":8}`, `{"ip":"8.8.8.8","token":"secret"}`, `{"IP":"8.8.8.8"}`, `{"ip":"\ud800"}`, `{"ip":"\udc00"}`, "{\"ip\":\"\xff\"}", `{"ip":"8.8.8.8"} {}`, strings.Repeat(" ", 1025), `{"ip":"2606:4700::1111"}`} {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			var n atomic.Int32
			c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, body)
			})
			o, e := c.Read(context.Background(), IPv4)
			if e != ErrUnavailable || o != (Observation{}) || n.Load() != 1 {
				t.Fatal("invalid response accepted/fallback or request not exercised", e, n.Load())
			}
		})
	}
}
func TestCloseCancelsAndJoinsBorrowedCopy(t *testing.T) {
	started := make(chan struct{})
	released := make(chan struct{})
	c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
			t.Error("server cancel not observed")
		}
		close(released)
	})
	copyClient := *c
	result := make(chan error, 1)
	go func() { _, e := c.Read(context.Background(), IPv4); result <- e }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request never admitted")
	}
	c.Close()
	c.Close()
	select {
	case e := <-result:
		if e != ErrUnavailable {
			t.Fatal("closed call reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("Read result was not delivered after Close joined")
	}
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("TLS request did not end")
	}
	if o, e := copyClient.Read(context.Background(), IPv4); e != ErrUnavailable || o != (Observation{}) {
		t.Fatal("copy escaped close")
	}
}
func TestPrecanceledAndInvalidFamilyZeroIO(t *testing.T) {
	c, _ := owned(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid request performed IO") })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, v := range []struct {
		ctx context.Context
		f   Family
	}{{ctx, IPv4}, {nil, IPv4}, {context.Background(), "other"}} {
		o, e := c.Read(v.ctx, v.f)
		if e == nil || o != (Observation{}) {
			t.Fatal("invalid input succeeded")
		}
	}
}

func TestNoRetryRedirectStatusAndEncoding(t *testing.T) {
	for _, mode := range []string{"closed", "redirect", "status", "encoding", "mime"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch mode {
				case "closed":
					conn, _, e := w.(http.Hijacker).Hijack()
					if e == nil {
						conn.Close()
					}
					return
				case "redirect":
					w.Header().Set("Location", "https://api.ipify.org/?format=json")
					w.WriteHeader(302)
				case "status":
					w.WriteHeader(403)
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "mime":
					w.Header().Set("Content-Type", "text/plain")
				}
				io.WriteString(w, `{"ip":"8.8.8.8"}`)
			})
			o, e := c.Read(context.Background(), IPv4)
			if e != ErrUnavailable || o != (Observation{}) || calls.Load() != 1 {
				t.Fatal("failure retried or accepted", e, calls.Load())
			}
		})
	}
}
func TestCallerDeadlineAndWrongTLS(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		started := make(chan struct{})
		c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
			close(started)
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
				t.Error("no cancellation")
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		begin := time.Now()
		o, e := c.Read(ctx, IPv4)
		if e != ErrUnavailable || o != (Observation{}) || time.Since(begin) > time.Second {
			t.Fatal("deadline ignored")
		}
		select {
		case <-started:
		default:
			t.Fatal("did not exercise active IO")
		}
	})
	t.Run("trust", func(t *testing.T) {
		c, _ := owned(t, func(http.ResponseWriter, *http.Request) { t.Error("untrusted TLS reached handler") })
		tr := c.state.http.Transport.(*http.Transport)
		tr.TLSClientConfig.RootCAs = x509.NewCertPool()
		o, e := c.Read(context.Background(), IPv4)
		if e != ErrUnavailable || o != (Observation{}) {
			t.Fatal("untrusted TLS accepted")
		}
	})
	t.Run("hostname", func(t *testing.T) {
		c, _ := owned(t, func(http.ResponseWriter, *http.Request) { t.Error("wrong hostname reached handler") })
		tr := c.state.http.Transport.(*http.Transport)
		tr.TLSClientConfig.ServerName = "wrong.example"
		o, e := c.Read(context.Background(), IPv4)
		if e != ErrUnavailable || o != (Observation{}) {
			t.Fatal("wrong SAN accepted")
		}
	})
}
func TestNoPreviousObservationFallback(t *testing.T) {
	var calls atomic.Int32
	c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ip":"8.8.8.8"}`)
	})
	if _, e := c.Read(context.Background(), IPv4); e != nil {
		t.Fatal(e)
	}
	if o, e := c.Read(context.Background(), IPv4); e != ErrUnavailable || o != (Observation{}) || calls.Load() != 2 {
		t.Fatal("stale fallback/retry")
	}
}
