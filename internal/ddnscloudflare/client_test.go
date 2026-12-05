package ddnscloudflare

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "synthetic-only-token-never-real"

var record = Record{strings.Repeat("a", 32), strings.Repeat("b", 32), "home.example", "A"}

func envelope(r Record, ip string) string {
	return fmt.Sprintf(`{"success":true,"errors":[],"messages":[],"result":{"id":%q,"name":%q,"type":%q,"content":%q,"proxied":false,"ttl":300,"comment":"vendor extension"}}`, r.RecordID, r.Name, r.Type, ip)
}
func fixture(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned-fixture"}, DNSNames: []string{"api.cloudflare.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	s.Config.ReadTimeout = 2 * time.Second
	s.StartTLS()
	t.Cleanup(s.Close)
	c, e := New(testToken)
	if e != nil {
		t.Fatal(e)
	}
	// Private test-only route retains the production URL, SNI and CA verification.
	tr := &http.Transport{Proxy: nil, DisableCompression: true, MaxResponseHeaderBytes: 8192, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "api.cloudflare.com:443" {
			return nil, fmt.Errorf("unexpected authority")
		}
		return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
	}}
	c.http = &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("no redirect") }}
	t.Cleanup(tr.CloseIdleConnections)
	return c, s
}
func TestOwnedTLSReadAndContentOnlyUpdate(t *testing.T) {
	for _, kind := range []string{"A", "AAAA"} {
		t.Run(kind, func(t *testing.T) {
			r := record
			r.Type = kind
			before, after := "192.0.2.1", "192.0.2.2"
			if kind == "AAAA" {
				before, after = "2001:db8::1", "2001:db8::2"
			}
			var calls atomic.Int32
			c, _ := fixture(t, func(w http.ResponseWriter, q *http.Request) {
				calls.Add(1)
				if q.Host != "api.cloudflare.com" || q.URL.Path != "/client/v4/zones/"+r.ZoneID+"/dns_records/"+r.RecordID || q.Header.Get("Authorization") != "Bearer "+testToken || q.URL.RawQuery != "" {
					t.Error("wrong official request")
				}
				switch q.Method {
				case "GET":
					fmt.Fprint(w, envelope(r, before))
				case "PATCH":
					b, _ := io.ReadAll(q.Body)
					var payload map[string]string
					if json.Unmarshal(b, &payload) != nil || len(payload) != 1 || payload["content"] != after {
						t.Errorf("not content-only: %s", b)
					}
					fmt.Fprint(w, envelope(r, after))
				default:
					t.Error("wrong method")
				}
			})
			got, e := c.Read(context.Background(), r)
			if e != nil || got.Content != before || got.Record != r {
				t.Fatalf("GET got=%+v err=%v", got, e)
			}
			got, e = c.Update(context.Background(), r, after)
			if e != nil || got.Content != after {
				t.Fatalf("PATCH got=%+v err=%v", got, e)
			}
			if calls.Load() != 2 {
				t.Fatal(calls.Load())
			}
		})
	}
}
func TestCanonicalInputsZeroIO(t *testing.T) {
	for _, token := range []string{"", "a\r\nb", strings.Repeat("x", 4097), " a", "a b", "a\x00b", "密码"} {
		if _, e := New(token); !errors.Is(e, ErrInvalid) {
			t.Errorf("accepted invalid token length %d", len(token))
		}
	}
	var calls atomic.Int32
	c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	bad := []Record{record, record, record, record, record, record, record, record}
	bad[0].ZoneID = "../"
	bad[1].RecordID = strings.Repeat("B", 32)
	bad[2].Name = "中文.example"
	bad[3].Name = "Home.example"
	bad[4].Name = "home.example."
	bad[5].Type = "CNAME"
	bad[6].Name = "a..example"
	bad[7].Name = "-bad.example"
	for _, r := range bad {
		if _, e := c.Read(context.Background(), r); !errors.Is(e, ErrInvalid) {
			t.Errorf("invalid identity accepted: %+v %v", r, e)
		}
	}
	for _, ip := range []string{"::1", "192.0.2.1:53", " 192.0.2.1", "192.000.2.1"} {
		if _, e := c.Update(context.Background(), record, ip); !errors.Is(e, ErrInvalid) {
			t.Errorf("invalid IP %q: %v", ip, e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := c.Update(ctx, record, "192.0.2.2"); !errors.Is(e, ErrInvalid) {
		t.Errorf("precancel %v", e)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input performed IO")
	}
}
func TestMalformedAndUncertainResponses(t *testing.T) {
	good := envelope(record, "192.0.2.2")
	bodies := []string{strings.Replace(good, `"success":true`, `"success":true,"success":false`, 1), strings.Replace(good, `"proxied":false`, `"proxied":null`, 1), strings.Replace(good, `"proxied":false`, `"proxied":true`, 1), strings.Replace(good, `"type":"A"`, `"type":"AAAA"`, 1), strings.Replace(good, record.RecordID, strings.Repeat("c", 32), 1), strings.Replace(good, `"errors":[]`, `"errors":[{"message":"`+testToken+`"}]`, 1), good + `{}`, strings.Repeat("x", 65537), strings.Replace(good, `"name":"home.example"`, `"name":"other.example"`, 1), strings.Replace(good, `"content":"192.0.2.2"`, `"content":null`, 1)}
	for i, body := range bodies {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var calls atomic.Int32
			c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); fmt.Fprint(w, body) })
			if _, e := c.Read(context.Background(), record); !errors.Is(e, ErrRead) {
				t.Fatalf("read %v", e)
			}
			if _, e := c.Update(context.Background(), record, "192.0.2.2"); !errors.Is(e, ErrUnknown) || strings.Contains(fmt.Sprint(e), testToken) {
				t.Fatalf("patch %v", e)
			}
			if calls.Load() != 2 {
				t.Fatal("unexpected retry", calls.Load())
			}
		})
	}
}
func TestLostPATCHAndHTTPFailuresStayUnknown(t *testing.T) {
	for _, status := range []int{0, 401, 403, 429, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var patch atomic.Int32
			c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					fmt.Fprint(w, envelope(record, "192.0.2.2"))
					return
				}
				patch.Add(1)
				if status == 0 {
					conn, _, e := w.(http.Hijacker).Hijack()
					if e == nil {
						conn.Close()
					}
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, testToken)
			})
			_, e := c.Update(context.Background(), record, "192.0.2.2")
			if !errors.Is(e, ErrUnknown) {
				t.Fatal(e)
			}
			got, e := c.Read(context.Background(), record)
			if e != nil || got.Content != "192.0.2.2" {
				t.Fatal("readback", got, e)
			}
			if patch.Load() != 1 {
				t.Fatal("automatic retry")
			}
		})
	}
}
func TestTransportPolicyAndSecretFormatting(t *testing.T) {
	c, e := New(testToken)
	if e != nil {
		t.Fatal(e)
	}
	if c.http == nil {
		t.Fatal("missing production client")
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || !tr.DisableCompression || tr.MaxResponseHeaderBytes == 0 || c.http.Timeout <= 0 {
		t.Fatal("unsafe transport")
	}
	if c.http.CheckRedirect == nil || c.http.CheckRedirect(nil, nil) == nil {
		t.Fatal("redirect enabled")
	}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, testToken) {
			t.Fatal("secret formatting")
		}
	}
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), testToken) {
		t.Fatal("secret JSON")
	}
}
func TestRedirectAndCancellation(t *testing.T) {
	var leak atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leak.Add(1) }))
	defer trap.Close()
	c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL, http.StatusTemporaryRedirect)
	})
	if _, e := c.Update(context.Background(), record, "192.0.2.2"); !errors.Is(e, ErrUnknown) {
		t.Fatal(e)
	}
	if leak.Load() != 0 {
		t.Fatal("redirect followed")
	}
	entered := make(chan struct{})
	var patchCount atomic.Int32
	c, _ = fixture(t, func(w http.ResponseWriter, r *http.Request) {
		patchCount.Add(1)
		b, e := io.ReadAll(io.LimitReader(r.Body, 129))
		if e != nil || string(b) != `{"content":"192.0.2.2"}` {
			t.Error("incomplete PATCH body", e)
			return
		}
		close(entered)
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			t.Error("server cancellation cleanup exceeded budget")
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := c.Update(ctx, record, "192.0.2.2"); done <- e }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no request")
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, ErrUnknown) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel unbounded")
	}
	if patchCount.Load() != 1 {
		t.Fatal("cancelled PATCH retried")
	}
}

func TestTLSVerificationAndResponseBudgets(t *testing.T) {
	for _, mode := range []string{"untrusted", "wrong-name", "headers", "encoding", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var requests atomic.Int32
			c, s := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				switch mode {
				case "headers":
					w.Header().Set("X-Large", strings.Repeat("x", 16384))
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "deadline":
					<-r.Context().Done()
					return
				}
				fmt.Fprint(w, envelope(record, "192.0.2.2"))
			})
			s.Config.ErrorLog = log.New(io.Discard, "", 0)
			tr := c.http.Transport.(*http.Transport)
			if mode == "untrusted" {
				tr.TLSClientConfig.RootCAs = x509.NewCertPool()
			}
			if mode == "wrong-name" {
				tr.TLSClientConfig.ServerName = "wrong.example"
			}
			start := time.Now()
			_, e := c.Update(context.Background(), record, "192.0.2.2")
			if !errors.Is(e, ErrUnknown) {
				t.Fatalf("%s returned %v", mode, e)
			}
			if time.Since(start) > 3*time.Second {
				t.Fatal("operation exceeded bounded fixture observation")
			}
			if (mode == "untrusted" || mode == "wrong-name") && requests.Load() != 0 {
				t.Fatal("credential reached untrusted TLS origin")
			}
		})
	}
}

func TestReadOnlyNoOpAndMismatchedPATCH(t *testing.T) {
	var patches atomic.Int32
	c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" {
			patches.Add(1)
		}
		fmt.Fprint(w, envelope(record, "192.0.2.1"))
	})
	for i := 0; i < 2; i++ {
		s, e := c.Read(context.Background(), record)
		if e != nil || s.Content != "192.0.2.1" {
			t.Fatal(s, e)
		}
	}
	if patches.Load() != 0 {
		t.Fatal("read/no-op observation mutated record")
	}
	if _, e := c.Update(context.Background(), record, "192.0.2.2"); !errors.Is(e, ErrUnknown) {
		t.Fatal("mismatched response", e)
	}
	if patches.Load() != 1 {
		t.Fatal("unexpected retry")
	}
}

func TestInvalidPunycodeZeroIO(t *testing.T) {
	var requests atomic.Int32
	c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, envelope(record, "192.0.2.1"))
	})
	r := record
	r.Name = "xn--0.example"
	if _, e := c.Read(context.Background(), r); !errors.Is(e, ErrInvalid) {
		t.Fatalf("invalid punycode accepted: %v", e)
	}
	if requests.Load() != 0 {
		t.Fatal("invalid name sent")
	}
}
