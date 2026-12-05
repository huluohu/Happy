//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeGRPCProxyCompressedLifecycle(t *testing.T) {
	port := func() string {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	const password = "synthetic isolated gRPC route manager password"
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Fixture Manager"}, password)
	if err != nil {
		local.Close()
		t.Fatal(err)
	}
	_, err = local.Execute(plan.ID, true)
	local.Close()
	if err != nil {
		t.Fatal(err)
	}

	// An independent application behind a real TLS+h2 listener. Echo keeps the
	// request/response bytes comparable while the client controls compression.
	var healthMode, healthCalls atomic.Int32
	healthMode.Store(1)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/grpc.health.v1.Health/Check" {
			healthCalls.Add(1)
			b, e := io.ReadAll(r.Body)
			if e != nil || !bytes.Equal(b, []byte{0, 0, 0, 0, 0}) || r.ProtoMajor != 2 || r.TLS == nil || r.Header.Get("Grpc-Timeout") == "" ||
				r.Header.Get("Cookie") != "" || r.Header.Get("X-Happy-Owner") != "" || r.Header.Get("Authorization") != "" {
				t.Error("wrong dedicated health request")
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/grpc")
			mode := healthMode.Load()
			if mode == 12 {
				w.Header().Set("Grpc-Status", "12")
				return
			}
			w.Header().Set("Trailer", "Grpc-Status")
			_, _ = w.Write([]byte{0, 0, 0, 0, 2, 8, byte(mode)})
			w.Header().Set("Grpc-Status", "0")
			return
		}
		if r.ProtoMajor != 2 || r.TLS == nil || r.Header.Get("Grpc-Encoding") != "gzip" || r.Header.Get("Grpc-Accept-Encoding") != "identity,gzip" {
			t.Error("upstream did not receive verified protocol and compression headers")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/grpc+proto")
		w.Header().Set("Trailer", "Grpc-Status")
		w.Header().Set("Grpc-Encoding", "gzip")
		send := func(b []byte) bool {
			if _, err := w.Write(b); err != nil {
				return false
			}
			return http.NewResponseController(w).Flush() == nil
		}
		method := strings.TrimPrefix(r.URL.Path, "/example.Stream/")
		count := 0
		var last []byte
		for {
			var h [5]byte
			_, e := io.ReadFull(r.Body, h[:])
			if e == io.EOF {
				break
			}
			n := binary.BigEndian.Uint32(h[1:])
			if e != nil || n > 2048 {
				t.Error("fixture input", e, n)
				return
			}
			b := make([]byte, n)
			if _, e := io.ReadFull(r.Body, b); e != nil {
				t.Error(e)
				return
			}
			last = append(h[:], b...)
			if method == "Bidi" && !send(last) {
				return
			}
			count++
		}
		switch method {
		case "Unary":
			if count != 1 || !send(last) {
				t.Error("unary RPC contract", count)
				return
			}
		case "Server":
			if count != 1 || !send(last) || !send(last) {
				t.Error("server stream contract", count)
				return
			}
		case "Client":
			if count != 2 || !send(last) {
				t.Error("client stream contract", count)
				return
			}
		case "Bidi":
			if count != 2 {
				t.Error("bidi RPC contract", count)
				return
			}
		default:
			t.Error("method not routed")
			return
		}
		w.Header().Set("Grpc-Status", "0")
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()
	target := up.Listener.Addr().String()
	trust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}))

	bind := port()
	_, mp, _ := net.SplitHostPort(bind)
	origin := "https://localhost:" + mp
	tlsPath, _, roots := nativeManagementTLSFixture(t, dir)
	stop := startNativeDeviceProcess(t, dir, bind, origin, tlsPath, "", roots)
	route := core.Spec{Kind: "grpc", Name: "native-grpc", Listen: port(), Target: target, GRPC: &core.GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 5, MaxConcurrentRPCs: 3, ServerName: up.Certificate().DNSNames[0], RootPEM: trust}}
	configure := func(c *nativeDeviceClient, name string) {
		t.Helper()
		var p core.Plan
		if e := json.Unmarshal(c.require(t, "/api/preview", route), &p); e != nil || p.ID == "" {
			t.Fatal("preview", e)
		}
		var j core.Job
		if e := json.Unmarshal(c.require(t, "/api/execute", map[string]any{"planId": p.ID, "key": "native-grpc-" + name + strings.Repeat("0", 24), "confirm": true}), &j); e != nil || j.Status != "succeeded" {
			t.Fatal("execute", name, j.Status, e)
		}
	}
	login := func() *nativeDeviceClient {
		c := nativeDeviceHTTPClient(t, bind, origin, roots)
		c.passwordLogin(t, password)
		return c
	}
	owner := login()
	configure(owner, "save")
	const healthPath = "/api/grpc/upstream-health"
	version := func(o *nativeDeviceClient) uint64 {
		t.Helper()
		var st struct {
			Version              uint64
			CanProbeGRPCUpstream bool
		}
		if e := json.Unmarshal(o.require(t, "/api/state", nil), &st); e != nil || st.Version == 0 || !st.CanProbeGRPCUpstream {
			t.Fatal("native configuration version unavailable", e)
		}
		return st.Version
	}
	input := func(o *nativeDeviceClient) map[string]any {
		return map[string]any{"name": route.Name, "version": version(o)}
	}
	if x := owner.call(t, healthPath, input(owner)); x.status != 409 || healthCalls.Load() != 0 {
		t.Fatal("stopped route dispatched health", x.status)
	}
	route.Enabled = true
	configure(owner, "start")
	old := input(owner)
	old["version"] = uint64(0)
	if x := owner.call(t, healthPath, old); x.status != 409 || healthCalls.Load() != 0 {
		t.Fatal("stale version dispatched health", x.status)
	}
	badPath := input(owner)
	badPath["target"] = route.Target
	if x := owner.call(t, healthPath, badPath); x.status != 400 || healthCalls.Load() != 0 {
		t.Fatal("probe accepted user supplied target", x.status)
	}
	originalOwner := owner.owner
	owner.owner = ""
	if x := owner.call(t, healthPath, map[string]any{"name": route.Name, "version": uint64(2)}); x.status != 403 || healthCalls.Load() != 0 {
		t.Fatal("management owner proof not required", x.status)
	}
	owner.owner = originalOwner
	check := func(o *nativeDeviceClient, want string) {
		t.Helper()
		var result core.GRPCHealthResult
		if e := json.Unmarshal(o.require(t, healthPath, input(o)), &result); e != nil || result.Status != want {
			t.Fatalf("health %s, want %s, %v", result.Status, want, e)
		}
	}
	check(owner, "serving")
	healthMode.Store(2)
	check(owner, "not_serving")
	healthMode.Store(12)
	check(owner, "unimplemented")
	if healthCalls.Load() != 3 {
		t.Fatal("health check repeated or skipped", healthCalls.Load())
	}

	frame := func(data string, compressed bool) []byte {
		t.Helper()
		body := []byte(data)
		h := make([]byte, 5)
		if compressed {
			var dst bytes.Buffer
			z := gzip.NewWriter(&dst)
			if _, e := z.Write(body); e != nil {
				t.Fatal(e)
			}
			if e := z.Close(); e != nil {
				t.Fatal(e)
			}
			h[0] = 1
			body = dst.Bytes()
		}
		binary.BigEndian.PutUint32(h[1:], uint32(len(body)))
		return append(h, body...)
	}
	gzipBytes, identityBytes := frame("native compressed RPC message", true), frame("plain interleaved RPC message", false)
	rpc := func(t *testing.T, method string) {
		t.Helper()
		httpVersions := new(http.Protocols)
		httpVersions.SetUnencryptedHTTP2(true)
		tr := &http.Transport{Protocols: httpVersions}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cc, e := tr.NewClientConn(ctx, "http", route.Listen)
		if e != nil {
			t.Fatal(e)
		}
		defer cc.Close()
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		req, e := http.NewRequestWithContext(ctx, "POST", "http://"+route.Listen+"/example.Stream/"+method, pr)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/grpc+proto")
		req.Header.Set("Te", "trailers")
		req.Header.Set("Grpc-Encoding", "gzip")
		req.Header.Set("Grpc-Accept-Encoding", "gzip")
		type outcome struct {
			resp *http.Response
			err  error
		}
		res := make(chan outcome, 1)
		go func() { r, e := cc.RoundTrip(req); res <- outcome{r, e} }()
		if _, e := pw.Write(gzipBytes); e != nil {
			t.Fatal(e)
		}
		if method == "Client" {
			if _, e := pw.Write(identityBytes); e != nil {
				t.Fatal(e)
			}
		}
		if method != "Bidi" {
			if e := pw.Close(); e != nil {
				t.Fatal(e)
			}
		}
		var resp *http.Response
		select {
		case o := <-res:
			if o.err != nil {
				t.Fatal(o.err)
			}
			resp = o.resp
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		defer resp.Body.Close()
		if resp.Header.Get("Grpc-Encoding") != "gzip" || resp.ProtoMajor != 2 {
			t.Fatal("compression negotiation", resp.Header)
		}
		expect := func(want []byte) {
			t.Helper()
			b := make([]byte, len(want))
			if _, e := io.ReadFull(resp.Body, b); e != nil || !bytes.Equal(want, b) {
				t.Fatal("frame", e)
			}
		}
		switch method {
		case "Unary":
			expect(gzipBytes)
		case "Server":
			expect(gzipBytes)
			expect(gzipBytes)
		case "Client":
			expect(identityBytes)
		case "Bidi":
			expect(gzipBytes) // Must arrive before the second message exists.
			if _, e := pw.Write(identityBytes); e != nil {
				t.Fatal(e)
			}
			expect(identityBytes)
			if e := pw.Close(); e != nil {
				t.Fatal(e)
			}
		}
		if b, e := io.ReadAll(resp.Body); e != nil || len(b) != 0 || resp.Trailer.Get("Grpc-Status") != "0" {
			t.Fatal("terminal status", e, resp.Trailer)
		}
	}
	for _, mode := range []string{"Unary", "Server", "Client", "Bidi"} {
		t.Run(mode, func(t *testing.T) { rpc(t, mode) })
	}
	stop()
	stop = startNativeDeviceProcess(t, dir, bind, origin, tlsPath, "", roots)
	owner = login()
	rpc(t, "Bidi")
	healthMode.Store(1)
	check(owner, "serving")
	route.Enabled = false
	configure(owner, "stop")
	if x := owner.call(t, healthPath, input(owner)); x.status != 409 || healthCalls.Load() != 4 {
		t.Fatal("stopped route contacted health endpoint", x.status)
	}

	if conn, e := net.DialTimeout("tcp4", route.Listen, time.Second); e == nil {
		conn.Close()
		t.Fatal("stopped listener still accepting")
	}
	stop()
	t.Log("configured, verified all four RPC modes and bidi after restart, then stopped", route.Name)
}
