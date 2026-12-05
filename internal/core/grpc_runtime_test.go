package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func grpcTestCert(t *testing.T, expired bool) (tls.Certificate, string) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	end := time.Now().Add(time.Hour)
	if expired {
		end = time.Now().Add(-time.Hour)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(71), DNSNames: []string{"fixture.local", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: end, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert, e := tls.X509KeyPair(root, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if e != nil {
		t.Fatal(e)
	}
	return cert, string(root)
}
func grpcTestUpstream(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	cert, root := grpcTestCert(t, false)
	l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if e != nil {
		t.Fatal(e)
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	s := &http.Server{Protocols: p, Handler: h}
	done := make(chan struct{})
	go func() { defer close(done); s.Serve(l) }()
	t.Cleanup(func() { s.Close(); <-done })
	return l.Addr().String(), root
}
func grpcTestSpec(t *testing.T, target, root string) Spec {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	return Spec{Name: "grpc-test", Kind: "grpc", Listen: addr, Target: target, GRPC: &GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 3, MaxConcurrentRPCs: 16, ServerName: "fixture.local", RootPEM: root}}
}
func grpcTestRuntime(t *testing.T, s Spec) *grpcRuntime {
	t.Helper()
	rt, e := newGRPCRuntime(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	rt.start()
	t.Cleanup(rt.closeAndWait)
	return rt
}
func grpcTestConn(t *testing.T, a string) *http.ClientConn {
	t.Helper()
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: p, DisableCompression: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, e := tr.NewClientConn(ctx, "http", a)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

type grpcTestOutcome struct {
	response *http.Response
	err      error
}

func grpcTestAsyncRequest(t *testing.T, cc *http.ClientConn, a, path string, body io.Reader) <-chan grpcTestOutcome {
	t.Helper()
	r, e := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+a+path, body)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("Te", "trailers")
	r.Header["X-Multi"] = []string{"one", "two"}
	r.Header.Set("X-Value-Bin", "YQ==,Yg")
	r.Header.Set("Authorization", "Bearer synthetic")
	r.Header.Set("Cookie", "synthetic")
	r.Header.Set("X-Happy-Session", "synthetic")
	r.Header.Set("Forwarded", "synthetic")
	out := make(chan grpcTestOutcome, 1)
	go func() { resp, err := cc.RoundTrip(r); out <- grpcTestOutcome{resp, err} }()
	return out
}
func grpcTestAwaitResponse(t *testing.T, ch <-chan grpcTestOutcome) *http.Response {
	t.Helper()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatal(got.err)
		}
		t.Cleanup(func() { got.response.Body.Close() })
		return got.response
	case <-time.After(grpcTestBound):
		t.Fatal("response timeout")
	}
	return nil
}
func grpcTestRequest(t *testing.T, cc *http.ClientConn, a, path string, body io.Reader) *http.Response {
	t.Helper()
	return grpcTestAwaitResponse(t, grpcTestAsyncRequest(t, cc, a, path, body))
}

func grpcRuntimeFrame(s string) []byte {
	b := make([]byte, 5+len(s))
	binary.BigEndian.PutUint32(b[1:5], uint32(len(s)))
	copy(b[5:], s)
	return b
}
func grpcTestReadFrame(t *testing.T, r io.Reader, want []byte) {
	t.Helper()
	b := make([]byte, len(want))
	if _, e := io.ReadFull(r, b); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("payload mismatch %x != %x", b, want)
	}
}
func TestGRPCRuntimeStreaming(t *testing.T) {
	for _, mode := range []string{"unary", "client", "server", "bidi"} {
		t.Run(mode, func(t *testing.T) {
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Happy-Session") != "" || r.Header.Get("Forwarded") != "" {
					t.Error("request identity filtering")
				}
				if got := r.Header.Values("X-Multi"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
					t.Errorf("request metadata %v", got)
				}
				if r.Header.Get("X-Value-Bin") != "YQ==,Yg" {
					t.Error("binary metadata changed")
				}
				w.Header()["X-Multi"] = []string{"a", "b"}
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Set-Cookie", "synthetic")
				w.Header().Set("X-Happy-Session", "synthetic")
				w.Header().Set("Trailer", "Grpc-Status, X-Tail-Bin, Set-Cookie, X-Happy-Session")
				w.WriteHeader(200)
				if mode == "bidi" {
					for i := 0; i < 2; i++ {
						b := make([]byte, 8)
						if _, e := io.ReadFull(r.Body, b); e != nil {
							t.Error(e)
							return
						}
						w.Write(b)
						http.NewResponseController(w).Flush()
					}
					io.Copy(io.Discard, r.Body)
				} else {
					b, e := io.ReadAll(r.Body)
					if e != nil {
						t.Error(e)
						return
					}
					w.Write(b)
					if mode == "server" {
						w.Write(grpcRuntimeFrame("two"))
					}
				}
				w.Header().Set("Grpc-Status", "0")
				w.Header().Set("X-Tail-Bin", "Yw==")
			}))
			rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
			cc := grpcTestConn(t, rt.address())
			one := grpcRuntimeFrame("one")
			want := append([]byte(nil), one...)
			var resp *http.Response
			if mode == "bidi" {
				pr, pw := io.Pipe()
				t.Cleanup(func() { pw.Close(); pr.Close() })
				ch := grpcTestAsyncRequest(t, cc, rt.address(), "/S/M", pr)
				if _, e := pw.Write(one); e != nil {
					t.Fatal(e)
				}
				resp = grpcTestAwaitResponse(t, ch)
				grpcTestReadFrame(t, resp.Body, one)
				two := grpcRuntimeFrame("two")
				if _, e := pw.Write(two); e != nil {
					t.Fatal(e)
				}
				grpcTestReadFrame(t, resp.Body, two)
				pw.Close()
				want = nil
			} else {
				if mode == "client" {
					want = append(want, grpcRuntimeFrame("two")...)
				}
				resp = grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(want))
				if mode == "server" {
					want = append(want, grpcRuntimeFrame("two")...)
				}
			}
			got, e := io.ReadAll(resp.Body)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("body %x want %x", got, want)
			}
			if resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("X-Tail-Bin") != "Yw==" {
				t.Fatalf("trailers %v", resp.Trailer)
			}
			if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("X-Happy-Session") != "" || resp.Trailer.Get("Set-Cookie") != "" || resp.Trailer.Get("X-Happy-Session") != "" {
				t.Error("response identity filtering")
			}
			if len(resp.Header.Values("X-Multi")) != 2 {
				t.Fatal(resp.Header)
			}
		})
	}
}
func TestGRPCRuntimeCloseRaces(t *testing.T) {
	for _, start := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-start", true: "started"}[start], func(t *testing.T) {
			s := grpcTestSpec(t, "127.0.0.1:11001", "")
			pool := make(chan struct{}, 128)
			rt, e := newGRPCRuntime(s, pool)
			if e != nil {
				t.Fatal(e)
			}
			if start {
				rt.start()
				rt.start()
			}
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Go(rt.closeAndWait)
			}
			wg.Wait()
			rt.start()
			if rt.healthy() {
				t.Error("closed runtime healthy")
			}
			if len(pool) != 0 {
				t.Fatal("leaked tokens", len(pool))
			}
		})
	}
}

// Rejecting handlers are owned too, even though no RPC token was obtained.
type grpcRejectWriter struct {
	entered, release chan struct{}
	h                http.Header
}

func (w *grpcRejectWriter) Header() http.Header         { return w.h }
func (w *grpcRejectWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *grpcRejectWriter) WriteHeader(int)             { close(w.entered); <-w.release }
func TestGRPCRuntimeCloseJoinsRejectedHandler(t *testing.T) {
	rt, e := newGRPCRuntime(grpcTestSpec(t, "127.0.0.1:11001", ""), make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	w := &grpcRejectWriter{make(chan struct{}), make(chan struct{}), make(http.Header)}
	r, _ := http.NewRequest("GET", "http://"+rt.address()+"/invalid", nil)
	returned := make(chan struct{})
	go func() { defer close(returned); rt.server.Handler.ServeHTTP(w, r) }()
	grpcAwait(t, w.entered)
	closed := make(chan struct{})
	go func() { rt.closeAndWait(); close(closed) }()
	select {
	case <-closed:
		t.Error("close returned with owned rejection handler active")
	case <-time.After(30 * time.Millisecond):
	}
	close(w.release)
	grpcAwait(t, returned)
	grpcAwait(t, closed)
}

func TestGRPCRuntimeCloseDuringDialAndRegister(t *testing.T) {
	for i := 0; i < 12; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				c, e := l.Accept()
				if e == nil {
					accepted <- c
				}
			}()
			rt := grpcTestRuntime(t, grpcTestSpec(t, l.Addr().String(), ""))
			cc := grpcTestConn(t, rt.address())
			done := make(chan struct{})
			go func() {
				defer close(done)
				r, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+rt.address()+"/S/M", nil)
				r.Header.Set("Content-Type", "application/grpc")
				r.Header.Set("Te", "trailers")
				resp, e := cc.RoundTrip(r)
				if e == nil {
					io.ReadAll(resp.Body)
					resp.Body.Close()
				}
			}()
			c := <-accepted
			defer c.Close()
			rt.closeAndWait()
			grpcAwait(t, done)
			c.SetReadDeadline(time.Now().Add(time.Second))
			_, e = io.Copy(io.Discard, c)
			if e != nil {
				t.Fatal("owned dialing socket did not reach EOF", e)
			}
			if len(rt.global) != 0 {
				t.Fatal("tokens retained", len(rt.global))
			}
		})
	}
}
func TestGRPCRuntimeServeFailureAndAcceptRace(t *testing.T) {
	for i := 0; i < 20; i++ {
		rt := grpcTestRuntime(t, grpcTestSpec(t, "127.0.0.1:11001", ""))
		var wg sync.WaitGroup
		for j := 0; j < 8; j++ {
			wg.Go(func() {
				c, e := net.DialTimeout("tcp", rt.address(), time.Second)
				if e == nil {
					c.Close()
				}
			})
		}
		if i%2 == 0 {
			rt.listener.Close()
		} else {
			rt.closeAndWait()
		}
		wg.Wait()
		grpcWait(t, func() bool { return !rt.healthy() })
		rt.closeAndWait()
		if len(rt.global) != 0 {
			t.Fatal("accept/register leaked", len(rt.global))
		}
	}
}
