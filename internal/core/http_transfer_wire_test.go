package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	transferWireBuffer = 32 << 10
	transferWireBytes  = 32 << 20
	transferWireSpan   = 35*time.Second + 200*time.Millisecond
	// Reviewed core input; the exact integrated qualification SHA/tree is recorded
	// by each captured gate, without embedding a self-referential commit hash.
	transferWireBaselineSource = "a4718c9ccfc5ebcd792dd237a6eda64c60aa94ba"
)

type transferWireCase struct {
	name                           string
	frontendTLS, upstreamTLS, pool bool
}

func transferWireCases() []transferWireCase {
	return []transferWireCase{
		{"http-http-single", false, false, false},
		{"http-http-pool", false, false, true},
		{"http-tls-single", false, true, false},
		{"http-tls-pool", false, true, true},
		{"tls-http-single", true, false, false},
		{"tls-http-pool", true, false, true},
		{"tls-tls-single", true, true, false},
		{"tls-tls-pool", true, true, true},
	}
}

type transferWireDigest struct {
	Bytes   int64
	SHA256  string
	Elapsed time.Duration
	Err     error
}

// The expected vector is built independently of the paced generator, using a
// fixed literal 0..255 byte cycle. It never allocates the complete payload.
func transferWireExpected(size int64) string {
	block, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	if err != nil {
		panic(err)
	}
	h := sha256.New()
	for left := size; left > 0; {
		n := min(left, int64(len(block)))
		h.Write(block[:n])
		left -= n
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A request-scoped, cancellable deterministic source. Absolute pacing means a
// fast consumer cannot turn a required 35-second transfer into a buffered copy.
// Both generation and verification use at most 32 KiB per call.
type transferWireBody struct {
	ctx      context.Context
	cancel   context.CancelFunc
	start    time.Time
	size     int64
	duration time.Duration
	mu       sync.Mutex
	offset   int64
	hash     hash.Hash
}

func newTransferWireBody(ctx context.Context, size int64, duration time.Duration) *transferWireBody {
	ctx, cancel := context.WithCancel(ctx)
	return &transferWireBody{ctx: ctx, cancel: cancel, start: time.Now(), size: size, duration: duration, hash: sha256.New()}
}

func (b *transferWireBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	offset := b.offset
	b.mu.Unlock()
	if offset == b.size {
		return 0, io.EOF
	}
	n := int(min(int64(min(len(p), transferWireBuffer)), b.size-offset))
	until := b.start.Add(time.Duration(int64(b.duration) * (offset + int64(n)) / b.size))
	if delay := time.Until(until); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-b.ctx.Done():
			timer.Stop()
			return 0, b.ctx.Err()
		}
	}
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	for i := range p[:n] {
		p[i] = byte(offset + int64(i))
	}
	b.mu.Lock()
	b.offset += int64(n)
	b.hash.Write(p[:n])
	b.mu.Unlock()
	return n, nil
}

func (b *transferWireBody) Close() error { b.cancel(); return nil }
func (b *transferWireBody) digest() transferWireDigest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return transferWireDigest{Bytes: b.offset, SHA256: hex.EncodeToString(b.hash.Sum(nil)), Elapsed: time.Since(b.start)}
}

func transferWireRead(r io.Reader, size int64) transferWireDigest {
	start := time.Now()
	h := sha256.New()
	n, err := io.CopyBuffer(h, io.LimitReader(r, size+1), make([]byte, transferWireBuffer))
	return transferWireDigest{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil)), Elapsed: time.Since(start), Err: err}
}

type transferWireWriter struct {
	writer io.Writer
	hash   hash.Hash
}

func (w transferWireWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.hash.Write(p[:n])
	return n, err
}

type transferWireFixture struct {
	gateway              *Gateway
	principal            Principal
	spec                 Spec
	client               *http.Client
	tlsConfig            *tls.Config
	baseURL              string
	size                 int64
	duration             time.Duration
	uploads, downloads   atomic.Int32
	probes               atomic.Int32
	probeLeak            atomic.Bool
	uploaded, downloaded chan transferWireDigest
	ctx                  context.Context
}

// Public Gateway approval, the unchanged shared server and real proxy handler
// are the only product seams. No connection hooks, private future runtime
// fields, global timeout overrides or real services participate in this helper.
func newTransferWireFixture(t *testing.T, tc transferWireCase, policy *HTTPTransferPolicy, size int64, duration time.Duration) *transferWireFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	f := &transferWireFixture{size: size, duration: duration, uploaded: make(chan transferWireDigest, 2), downloaded: make(chan transferWireDigest, 2), ctx: ctx}
	var peers []*httptest.Server
	t.Cleanup(func() {
		cancel()
		for _, peer := range peers {
			peer.CloseClientConnections()
			peer.Close()
		}
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && r.URL.Path == "/health" {
			f.probes.Add(1)
			if r.ContentLength > 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Happy-Fixture-Source") != "" {
				f.probeLeak.Store(true)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		switch r.URL.Path {
		case "/upload":
			f.uploads.Add(1)
			d := transferWireRead(r.Body, size)
			select {
			case f.uploaded <- d:
			default:
			}
			if d.Err != nil || d.Bytes != size {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/download":
			f.downloads.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			source := newTransferWireBody(r.Context(), size, duration)
			defer source.Close()
			h := sha256.New()
			start := time.Now()
			n, err := io.CopyBuffer(transferWireWriter{writer: w, hash: h}, source, make([]byte, transferWireBuffer))
			d := transferWireDigest{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil)), Elapsed: time.Since(start), Err: err}
			select {
			case f.downloaded <- d:
			default:
			}
		case "/stall":
			f.downloads.Add(1)
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			source := newTransferWireBody(r.Context(), transferWireBuffer, 0)
			defer source.Close()
			_, _ = io.CopyBuffer(w, source, make([]byte, transferWireBuffer))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
		case "/header":
			f.downloads.Add(1)
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			case <-ctx.Done():
			}
		case "/disconnect":
			f.downloads.Add(1)
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		default:
			http.NotFound(w, r)
		}
	})
	peerCount := 1
	if tc.pool {
		peerCount = 2
	}
	for i := 0; i < peerCount; i++ {
		peer := httptest.NewUnstartedServer(handler)
		// These bound our owned upstream fixture, never the product server.
		peer.Config.ReadHeaderTimeout = 2 * time.Second
		peer.Config.ReadTimeout = 85 * time.Second
		peer.Config.WriteTimeout = 85 * time.Second
		peer.Config.IdleTimeout = 2 * time.Second
		if tc.upstreamTLS {
			cert, key := frontendSyntheticMaterial(t)
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				t.Fatal("synthetic upstream key pair", err)
			}
			peer.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
			peer.StartTLS()
		} else {
			peer.Start()
		}
		peers = append(peers, peer)
	}
	// Explicit HTTPTransfer is identity-gated even on plaintext frontends.
	f.gateway, f.principal, _ = accessGateway(t)
	listen := freeAddress(t)
	f.spec = sharedSpec(t, "wire-transfer", listen, "business.test", strings.TrimPrefix(strings.TrimPrefix(peers[0].URL, "https://"), "http://"), "")
	if policy != nil {
		p := *policy
		f.spec.HTTPTransfer = &p
	}
	if tc.upstreamTLS {
		f.spec.UpstreamScheme = "https"
		f.spec.TLSServerName = "business.test"
		for _, peer := range peers {
			f.spec.TLSRootPEM += rootPEM(peer)
		}
	}
	if tc.pool {
		f.spec.BackendPool = &BackendPoolPolicy{Mode: "round-robin", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 1000, Targets: []BackendTarget{{Target: strings.TrimPrefix(strings.TrimPrefix(peers[1].URL, "https://"), "http://"), TLSServerName: f.spec.TLSServerName}}}
	}
	var cert, key []byte
	if tc.frontendTLS {
		cert, key = frontendSyntheticMaterial(t)
		plan, err := f.gateway.PreviewPublicCertificate(f.principal, "server-cert", string(cert), true)
		if err != nil {
			t.Fatal("synthetic frontend certificate preview", err)
		}
		job, err := f.gateway.Execute(f.principal, plan.ID, "wire-public-cert")
		if err != nil || job.Status != "succeeded" {
			t.Fatal("synthetic frontend certificate approval", err, job.Status)
		}
	}
	applyShared(t, f.gateway, f.principal, f.spec, "wire-start")
	scheme := "http"
	if tc.frontendTLS {
		frontendApprove(t, f.gateway, f.principal, f.spec, key)
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			t.Fatal("synthetic frontend root parse")
		}
		f.tlsConfig = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		scheme = "https"
	}
	f.baseURL = scheme + "://" + f.spec.HTTPHost
	transport := &http.Transport{Proxy: nil, TLSClientConfig: f.tlsConfig, TLSHandshakeTimeout: 3 * time.Second, ForceAttemptHTTP2: false, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != f.spec.HTTPHost {
			return nil, errors.New("fixture destination not owned")
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", listen)
	}}
	f.client = &http.Client{Transport: transport, Timeout: 80 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(transport.CloseIdleConnections)
	if tc.pool {
		deadline := time.Now().Add(5 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			state, err := f.gateway.Snapshot(f.principal)
			if err != nil {
				t.Fatal("pool public snapshot", err)
			}
			view := state.HTTPDiagnostics[f.spec.Name].BackendPool
			if view != nil && len(view.Members) == 2 && view.Members[0].Code == "healthy" && view.Members[1].Code == "healthy" {
				ready = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !ready {
			t.Fatal("owned pool members did not become healthy")
		}
	}
	t.Logf("owned fixture=%s frontend=%s upstreams=%d sourceID=%s", tc.name, listen, len(peers), transferWireBaselineSource)
	return f
}

type transferWireExchange struct {
	kind        string
	local, peer transferWireDigest
	status      int
	elapsed     time.Duration
	err         error
}

func (f *transferWireFixture) exchange(ctx context.Context, upload, closeConnection bool) transferWireExchange {
	start := time.Now()
	path, method := "/download", http.MethodGet
	var source *transferWireBody
	var body io.ReadCloser
	if upload {
		path, method = "/upload", http.MethodPost
		source = newTransferWireBody(ctx, f.size, f.duration)
		body = source
		defer source.Close()
	}
	result := transferWireExchange{kind: strings.TrimPrefix(path, "/")}
	req, err := http.NewRequestWithContext(ctx, method, f.baseURL+path, body)
	if err != nil {
		result.err = err
		return result
	}
	req.Close = closeConnection
	req.Header.Set("Idempotency-Key", "owned-fixture-no-replay")
	req.Header.Set("X-Happy-Fixture-Source", transferWireBaselineSource)
	if upload {
		req.ContentLength = f.size
	}
	response, err := f.client.Do(req)
	if response != nil {
		result.status = response.StatusCode
		if upload {
			_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
			if err == nil {
				err = readErr
			}
		} else {
			result.local = transferWireRead(response.Body, f.size)
			if err == nil {
				err = result.local.Err
			}
		}
		response.Body.Close()
	}
	if upload {
		source.Close()
		result.local = source.digest()
	}
	result.err = err
	result.elapsed = time.Since(start)
	peer := f.downloaded
	if upload {
		peer = f.uploaded
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case result.peer = <-peer:
	case <-timer.C:
		if result.err == nil {
			result.err = errors.New("owned peer receipt deadline")
		}
	case <-ctx.Done():
		if result.err == nil {
			result.err = ctx.Err()
		}
	}
	return result
}

func assertTransferWireComplete(t *testing.T, f *transferWireFixture, r transferWireExchange, minimum time.Duration) {
	t.Helper()
	wantStatus := http.StatusOK
	if r.kind == "upload" {
		wantStatus = http.StatusNoContent
	}
	wantHash := transferWireExpected(f.size)
	t.Logf("direction=%s elapsed=%s localBytes=%d peerBytes=%d localSHA256=%s peerSHA256=%s", r.kind, r.elapsed, r.local.Bytes, r.peer.Bytes, r.local.SHA256, r.peer.SHA256)
	if r.err != nil || r.local.Err != nil || r.peer.Err != nil || r.status != wantStatus || r.elapsed < minimum || r.local.Bytes != f.size || r.peer.Bytes != f.size || r.local.SHA256 != wantHash || r.peer.SHA256 != wantHash {
		t.Fatalf("%s transfer incomplete: status=%d elapsed=%s error=%T localError=%T peerError=%T", r.kind, r.status, r.elapsed, r.err, r.local.Err, r.peer.Err)
	}
	if minimum > 0 && r.peer.Elapsed < minimum {
		t.Fatalf("%s peer transfer too short: %s", r.kind, r.peer.Elapsed)
	}
}

// Fast seam qualification only. Passing this does not prove the long profile:
// the reviewed model-only source can already proxy these short exchanges.
func TestHTTPTransferWireFixtureSmoke(t *testing.T) {
	for _, tc := range transferWireCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newTransferWireFixture(t, tc, transferPolicyFixture(), 64<<10, 10*time.Millisecond)
			ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
			defer cancel()
			assertTransferWireComplete(t, f, f.exchange(ctx, true, false), 0)
			assertTransferWireComplete(t, f, f.exchange(ctx, false, false), 0)
			if f.uploads.Load() != 1 || f.downloads.Load() != 1 || f.probeLeak.Load() {
				t.Fatal("request replay or health probe inherited business data")
			}
		})
	}
}

// Catches widening legacy limits or accidentally installing the new lease on a
// nil policy. The 35.2-second download must be cut off by the actual unchanged
// 30-second product server, not by a test-shortened timeout or client deadline.
func TestHTTPTransferWireLegacyNilBaseline(t *testing.T) {
	f := newTransferWireFixture(t, transferWireCases()[0], nil, transferWireBytes, transferWireSpan)
	ctx, cancel := context.WithTimeout(f.ctx, 45*time.Second)
	defer cancel()
	r := f.exchange(ctx, false, false)
	t.Logf("legacy-nil sourceID=%s elapsed=%s status=%d localBytes=%d peerBytes=%d localSHA256=%s peerSHA256=%s error=%T peerError=%T", transferWireBaselineSource, r.elapsed, r.status, r.local.Bytes, r.peer.Bytes, r.local.SHA256, r.peer.SHA256, r.err, r.peer.Err)
	if r.status != http.StatusOK || r.err == nil || r.local.Bytes >= transferWireBytes || r.elapsed < 28*time.Second || r.elapsed > 34*time.Second || ctx.Err() != nil || f.downloads.Load() != 1 {
		t.Fatal("legacy product 30-second cutoff was not established")
	}
}

// Real product budgets, using the approved public profile and diagnostics.
func TestHTTPTransferWireLimits(t *testing.T) {
	for _, tc := range []struct {
		name, path, code string
		upload           bool
		policy           HTTPTransferPolicy
		minimum, maximum time.Duration
	}{
		{"upload-one-second", "/upload", "http_transfer_upload_timeout", true, HTTPTransferPolicy{"bounded-v1", 5, 1, 1}, 500 * time.Millisecond, 2500 * time.Millisecond},
		{"total-five-seconds", "/download", "http_transfer_total_timeout", false, HTTPTransferPolicy{"bounded-v1", 5, 5, 1}, 4500 * time.Millisecond, 7500 * time.Millisecond},
		{"response-header-one-second", "/header", "upstream_timeout", false, HTTPTransferPolicy{"bounded-v1", 5, 5, 1}, 500 * time.Millisecond, 2500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			duration := 8 * time.Second
			if tc.upload {
				duration = 3 * time.Second
			}
			f := newTransferWireFixture(t, transferWireCases()[0], &tc.policy, 64<<10, duration)
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			var body io.ReadCloser
			if tc.upload {
				body = newTransferWireBody(ctx, f.size, duration)
				defer body.Close()
			}
			method := http.MethodGet
			if tc.upload {
				method = http.MethodPost
			}
			req, err := http.NewRequestWithContext(ctx, method, f.baseURL+tc.path, body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.upload {
				req.ContentLength = f.size
			}
			start := time.Now()
			response, requestErr := f.client.Do(req)
			complete := false
			if response != nil {
				d := transferWireRead(response.Body, f.size)
				response.Body.Close()
				complete = response.StatusCode >= 200 && response.StatusCode < 300 && (tc.upload || tc.path == "/header" || d.Bytes == f.size && d.Err == nil)
				if requestErr == nil {
					requestErr = d.Err
				}
			}
			elapsed := time.Since(start)
			t.Logf("wire limit=%s elapsed=%s complete=%t error=%T", tc.name, elapsed, complete, requestErr)
			if complete || elapsed < tc.minimum || elapsed > tc.maximum || ctx.Err() != nil {
				t.Fatalf("bounded wire termination missing: %s", tc.name)
			}
			deadline := time.Now().Add(time.Second)
			var diagnostic HTTPDiagnostic
			for time.Now().Before(deadline) {
				state, err := f.gateway.Snapshot(f.principal)
				if err != nil {
					t.Fatal(err)
				}
				diagnostic = state.HTTPDiagnostics[f.spec.Name]
				if diagnostic.Code == tc.code && diagnostic.Failures == 1 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if diagnostic.Code != tc.code || diagnostic.Failures != 1 || f.uploads.Load()+f.downloads.Load() != 1 {
				t.Fatalf("wrong terminal observation: code=%s failures=%d dispatches=%d", diagnostic.Code, diagnostic.Failures, f.uploads.Load()+f.downloads.Load())
			}
		})
	}
}

func TestHTTPTransferWireAdmissionLimits(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		tls          bool
	}{
		{"http-partial-header", "GET /download HTTP/1.1\r\nHost: business.test", false},
		{"mixed-classifier-no-first-byte", "", true},
		{"tls-incomplete-handshake", "\x16", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wireCase := transferWireCases()[0]
			wireCase.frontendTLS = tc.tls
			f := newTransferWireFixture(t, wireCase, transferPolicyFixture(), 64<<10, time.Millisecond)
			c, err := net.DialTimeout("tcp4", f.spec.Listen, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err = c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if _, err = io.WriteString(c, tc.prefix); err != nil {
				t.Fatal(err)
			}
			_, err = io.CopyBuffer(io.Discard, io.LimitReader(c, 4096), make([]byte, transferWireBuffer))
			elapsed := time.Since(start)
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() || elapsed < 4500*time.Millisecond || elapsed > 7500*time.Millisecond || f.uploads.Load()+f.downloads.Load() != 0 {
				t.Fatalf("admission deadline missing: %s elapsed=%s error=%T", tc.name, elapsed, err)
			}
			t.Logf("admission=%s elapsed=%s dispatches=0", tc.name, elapsed)
		})
	}
}

// Healthy Connection: close is deliberately neutral, even when our independent
// receiving fixture proves all bytes arrived. Closed is not a product failure.
func TestHTTPTransferWireCompletionEvidence(t *testing.T) {
	for _, frontTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("healthy-close-tls-%t", frontTLS), func(t *testing.T) {
			tc := transferWireCases()[0]
			tc.frontendTLS = frontTLS
			f := newTransferWireFixture(t, tc, transferPolicyFixture(), 64<<10, 10*time.Millisecond)
			ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
			defer cancel()
			assertTransferWireComplete(t, f, f.exchange(ctx, false, true), 0)
			deadline := time.Now().Add(time.Second)
			var d HTTPDiagnostic
			for time.Now().Before(deadline) {
				state, err := f.gateway.Snapshot(f.principal)
				if err != nil {
					t.Fatal(err)
				}
				d = state.HTTPDiagnostics[f.spec.Name]
				if d.Code == "http_transfer_completion_unverified" {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if d.Code != "http_transfer_completion_unverified" || d.Failures != 0 || d.Rejected != 0 || d.Responses != 1 || f.downloads.Load() != 1 {
				t.Fatalf("healthy close incorrectly classified: code=%s responses=%d failures=%d rejected=%d", d.Code, d.Responses, d.Failures, d.Rejected)
			}
		})
	}
}

func TestHTTPTransferWireGenerator(t *testing.T) {
	t.Run("full-size-stream-vector", func(t *testing.T) {
		source := newTransferWireBody(context.Background(), transferWireBytes, 0)
		defer source.Close()
		got := transferWireRead(source, transferWireBytes)
		produced := source.digest()
		want := transferWireExpected(transferWireBytes)
		if got.Err != nil || got.Bytes != transferWireBytes || produced.Bytes != transferWireBytes || got.SHA256 != want || produced.SHA256 != want {
			t.Fatal("32 MiB streaming generator/vector mismatch")
		}
		t.Logf("generator-only bytes=%d SHA256=%s elapsed=%s; no network-duration qualification", got.Bytes, got.SHA256, got.Elapsed)
	})
	t.Run("cancel-interrupts-pacing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		source := newTransferWireBody(ctx, transferWireBuffer, time.Second)
		defer source.Close()
		cancel()
		start := time.Now()
		n, err := source.Read(make([]byte, transferWireBuffer))
		if n != 0 || !errors.Is(err, context.Canceled) || time.Since(start) > 100*time.Millisecond {
			t.Fatal("canceled fixture body remained blocked")
		}
	})
}
