package core

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGRPCHeadersBoundaryAndIsolation(t *testing.T) {
	h := http.Header{"Authorization": {"secret"}, "Cookie": {"secret"}, "X-Happy-Session": {"secret"}, "Foo-Bin": {"YQ==,,Yg"}, "Foo": {"ok", "é"}}
	before := h.Clone()
	o, e := grpcFilterHeaders(h, grpcRequestHeaderPhase, 0)
	if e != nil || o.Get("Authorization") != "secret" || o.Get("Cookie") != "" || o.Get("X-Happy-Session") != "" || len(o.Values("Foo")) != 1 || !reflect.DeepEqual(h, before) {
		t.Fatal(o, e)
	}
	o["Authorization"][0] = "changed"
	if h.Get("Authorization") != "secret" {
		t.Fatal("alias")
	}
	for _, phase := range []grpcHeaderPhase{grpcRequestHeaderPhase, grpcResponseHeaderPhase, grpcResponseTrailerPhase} {
		for _, k := range []string{"Cookie", "Set-Cookie", "X-Happy-Test", "Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Original-Url", "X-Rewrite-Url", "X-Original-Host", "X-Original-Proto", "Client-Ip", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "Fastly-Client-Ip", "X-Envoy-External-Address"} {
			o, e := grpcFilterHeaders(http.Header{k: {"secret"}}, phase, 0)
			if e != nil || len(o) != 0 {
				t.Fatal(k, phase, o, e)
			}
		}
		for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade", "Expect", "Content-Encoding", "Grpc-Unknown"} {
			_, e := grpcFilterHeaders(http.Header{k: {"secret"}}, phase, 0)
			if e == nil || strings.Contains(e.Error(), "secret") {
				t.Fatal(k, phase, e)
			}
		}
	}
	for _, n := range []int{8192, 8193} {
		_, e := grpcFilterHeaders(http.Header{"a": {strings.Repeat("x", n-33)}}, grpcRequestHeaderPhase, 0)
		if (e != nil) != (n == 8193) {
			t.Fatal(n, e)
		}
	}
	for _, h := range []http.Header{{"Grpc-Timeout": {"1S"}, "grpc-timeout": {"2S"}}, {"Foo-Bin": {"!!secret"}}, {"Grpc-Status": {"0"}}} {
		if _, e := grpcFilterHeaders(h, grpcRequestHeaderPhase, 0); e == nil {
			t.Fatal(h)
		}
	}
	now := time.Now()
	r := &http.Request{Method: "POST", ProtoMajor: 2, Host: "127.0.0.1:1234", URL: &url.URL{Path: "/pkg.Service/Method"}, Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "Grpc-Timeout": {"2S"}}}
	got, e := grpcValidateRequest(r, Spec{Listen: "127.0.0.1:1234", GRPC: &GRPCPolicy{MaxRPCSeconds: 3}}, now)
	if e != nil || got.Path != r.URL.Path || got.Header.Get("Grpc-Timeout") != "" || got.Header.Get("Grpc-Accept-Encoding") != "identity" || !got.Deadline.Equal(now.Add(2*time.Second)) {
		t.Fatal(got, e)
	}
	for _, path := range []string{"/a/b?x", "/a//b", "/a/../b", "/%61/b", "/a/b/", "/1/b"} {
		rr := r.Clone(context.Background())
		rr.URL = &url.URL{Path: path}
		if _, e := grpcValidateRequest(rr, Spec{Listen: r.Host, GRPC: &GRPCPolicy{MaxRPCSeconds: 3}}, now); e == nil {
			t.Fatal(path)
		}
	}
}
func TestGRPCTimeoutAndTerminal(t *testing.T) {
	for _, u := range []string{"H", "M", "S", "m", "u", "n"} {
		if d, ok, e := grpcTimeout([]string{"1" + u}); e != nil || !ok || d <= 0 {
			t.Fatal(u, d, e)
		}
	}
	for _, v := range [][]string{{""}, {"0S"}, {" 1S"}, {"123456789n"}, {"99999999H"}, {"1S", "2S"}, {"-1S"}} {
		if _, _, e := grpcTimeout(v); e == nil {
			t.Fatal(v)
		}
	}
	now := time.Now()
	ctx, c := context.WithDeadline(context.Background(), now.Add(time.Second))
	defer c()
	d, e := grpcDeadline(now, ctx, 3, []string{"2S"})
	if e != nil || !d.Equal(now.Add(time.Second)) {
		t.Fatal(d, e)
	}
	for _, dur := range []time.Duration{1, 99999999, 100000001, time.Hour, 300 * time.Second} {
		v, e := grpcRemainingTimeout(now.Add(dur), now)
		p, _, pe := grpcTimeout([]string{v})
		if e != nil || pe != nil || p > dur || p <= 0 {
			t.Fatal(dur, v, e)
		}
	}
	if _, e := grpcRemainingTimeout(now, now); e == nil {
		t.Fatal("expired")
	}
	header := http.Header{"Content-Type": {"application/grpc"}}
	for i := 0; i <= 16; i++ {
		h := header.Clone()
		h.Set("Grpc-Status", string([]byte{byte('0' + i)}))
		if i >= 10 {
			h.Set("Grpc-Status", "1"+string(rune('0'+i-10)))
		}
		got, e := grpcResponseTerminal(200, h, nil, 0, nil)
		if e != nil || got.Status != uint8(i) {
			t.Fatal(i, got, e)
		}
	}
	for _, v := range []string{"00", "-1", "17", ""} {
		h := header.Clone()
		h["Grpc-Status"] = []string{v}
		if _, e := grpcResponseTerminal(200, h, nil, 0, nil); e == nil {
			t.Fatal(v)
		}
	}
	for _, n := range []int64{1, 2, 5, 6} {
		h := header.Clone()
		h.Set("Grpc-Status", "0")
		if _, e := grpcResponseTerminal(200, h, nil, n, nil); e == nil {
			t.Fatal(n)
		}
	}
	if _, e := grpcResponseTerminal(200, header, http.Header{"Grpc-Status": {"0"}}, 6, io.ErrUnexpectedEOF); e == nil {
		t.Fatal("truncation")
	}
	for code, want := range map[int]uint8{400: 13, 401: 16, 403: 7, 404: 12, 429: 14, 502: 14, 503: 14, 504: 14, 200: 2, 500: 2} {
		if grpcHTTPFallback(code) != want {
			t.Fatal(code)
		}
	}
	got, e := grpcResponseTerminal(503, http.Header{"Content-Type": {"text/html"}, "Grpc-Status": {"7"}, "Grpc-Status-Details-Bin": {"!!"}}, nil, 0, nil)
	if e != nil || got.Status != 7 || got.Metadata.Get("Grpc-Status-Details-Bin") != "" {
		t.Fatal(got, e)
	}
}

func TestGRPCHeadersControlStages(t *testing.T) {
	controls := []struct {
		k, v    string
		allowed [3]bool
	}{
		{"Content-Type", "application/grpc", [3]bool{true, true, false}},
		{"Te", "trailers", [3]bool{true, false, false}},
		{"Grpc-Timeout", "1S", [3]bool{true, false, false}},
		{"Grpc-Encoding", "identity", [3]bool{true, true, false}},
		{"Grpc-Accept-Encoding", "identity", [3]bool{true, true, false}},
		{"Grpc-Message-Type", "pkg.Message", [3]bool{true, false, false}},
		{"Grpc-Status", "7", [3]bool{false, true, true}},
		{"Grpc-Message", "bad%XX", [3]bool{false, true, true}},
		{"Grpc-Status-Details-Bin", "!!", [3]bool{false, true, true}},
		{"Host", "127.0.0.1", [3]bool{false, false, false}},
	}
	for _, c := range controls {
		for p := grpcRequestHeaderPhase; p <= grpcResponseTrailerPhase; p++ {
			t.Run(c.k+strconv.Itoa(int(p)), func(t *testing.T) {
				_, e := grpcFilterHeaders(http.Header{c.k: {c.v}}, p, 0)
				if (e == nil) != c.allowed[p] {
					t.Fatal(e)
				}
				_, e = grpcFilterHeaders(http.Header{c.k: {c.v}, strings.ToLower(c.k): {c.v}}, p, 0)
				if e == nil {
					t.Fatal("case alias singleton accepted")
				}
			})
		}
	}
	for _, v := range []string{"", "YQ", "YQ==", ",", "YQ==,,Yg=="} {
		if _, e := grpcFilterHeaders(http.Header{"Data-Bin": {v}}, grpcResponseTrailerPhase, 0); e != nil {
			t.Fatal(v, e)
		}
	}
	for _, v := range []string{"Y", "YQ=", "YQ===", "YR==", "YQ==,!!", "YQ\n=="} {
		if _, e := grpcFilterHeaders(http.Header{"Data-Bin": {v}}, grpcResponseTrailerPhase, 0); e == nil {
			t.Fatal(v)
		}
	}
	for _, p := range []grpcHeaderPhase{grpcRequestHeaderPhase, grpcResponseHeaderPhase, grpcResponseTrailerPhase} {
		for _, n := range []int{8192, 8193} {
			_, e := grpcFilterHeaders(http.Header{"a": {strings.Repeat("x", n-33)}}, p, 0)
			if (e != nil) != (n == 8193) {
				t.Fatal(p, n, e)
			}
		}
	}
}
func TestGRPCTerminalInvalidCandidates(t *testing.T) {
	valid := http.Header{"Content-Type": {"application/grpc"}}
	for _, tc := range []struct {
		h, tr http.Header
		n     int64
	}{
		{http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0", "0"}}, nil, 0},
		{http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, http.Header{"Grpc-Status": {"0"}}, 0},
		{valid, http.Header{"Grpc-Status": {"00"}}, 0},
		{valid, http.Header{"Grpc-Status": {"0", "1"}}, 0},
	} {
		if _, e := grpcResponseTerminal(200, tc.h, tc.tr, tc.n, nil); e == nil {
			t.Fatal(tc)
		}
	}
	for _, code := range []int{200, 503} {
		for _, v := range []string{"0", "00", "17"} {
			if _, e := grpcResponseTerminal(code, http.Header{"Content-Type": {"text/html"}, "Grpc-Status": {v}}, nil, 0, nil); e == nil {
				t.Fatal(code, v)
			}
		}
	}
	out, e := grpcResponseTerminal(200, valid, http.Header{"Grpc-Status": {"7"}, "Grpc-Message": {"bad%XX"}, "Grpc-Status-Details-Bin": {"!!"}, "Authorization": {"sentinel"}}, 5, nil)
	if e != nil || out.Status != 7 || out.Message != "bad%XX" || out.Metadata.Get("Grpc-Status") != "" || out.Metadata.Get("Grpc-Status-Details-Bin") != "" || out.Metadata.Get("Authorization") != "sentinel" {
		t.Fatal(out, e)
	}
}

func TestGRPCHeadersReconstructionBudget(t *testing.T) {
	r := &http.Request{Method: "POST", ProtoMajor: 2, Host: "127.0.0.1:1234", URL: &url.URL{Path: "/a/b"}, Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}}}
	pseudo := len(":method") + 4 + 32 + len(":scheme") + 4 + 32 + len(":authority") + len(r.Host) + 32 + len(":path") + len(r.URL.Path) + 32
	base := 0
	for k, vs := range r.Header {
		for _, v := range vs {
			base += len(k) + len(v) + 32
		}
	}
	// Raw request fits, but the fixed accept-encoding control does not.
	r.Header.Set("A", strings.Repeat("x", 8192-pseudo-base-33))
	_, e := grpcValidateRequest(r, Spec{Listen: r.Host, GRPC: &GRPCPolicy{MaxRPCSeconds: 1}}, time.Now())
	if e != errGRPCLimit {
		t.Fatal(e)
	}
	// Filtering cannot hide an oversized private input.
	if _, e := grpcFilterHeaders(http.Header{"Cookie": {strings.Repeat("x", 8192)}}, grpcResponseTrailerPhase, 0); e != errGRPCLimit {
		t.Fatal(e)
	}
}

func TestGRPCHeadersUnqualifiedServicePath(t *testing.T) {
	s := Spec{Listen: "127.0.0.1:1234", GRPC: &GRPCPolicy{MaxRPCSeconds: 1}}
	for _, path := range []string{"/Service/Method", "/pkg.sub.Service/Method"} {
		r := &http.Request{Method: "POST", ProtoMajor: 2, Host: s.Listen, URL: &url.URL{Path: path}, Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}}}
		if _, e := grpcValidateRequest(r, s, time.Now()); e != nil {
			t.Fatal(path, e)
		}
		for _, u := range []*url.URL{{Path: path, RawQuery: "x=1"}, {Path: path, ForceQuery: true}, {Path: path, RawPath: "/%53ervice/Method"}, {Path: path, Fragment: "x"}, {Path: "/Service/./Method"}, {Path: "/Service//Method"}, {Path: "/Service/Method/"}} {
			rr := r.Clone(context.Background())
			rr.URL = u
			if _, e := grpcValidateRequest(rr, s, time.Now()); e == nil {
				t.Fatal(u)
			}
		}
	}
}

func TestGRPCTerminalMissingStatusFallback(t *testing.T) {
	h := http.Header{"Content-Type": {"application/grpc"}}
	tr := http.Header{"Business": {"safe"}}
	got, e := grpcResponseTerminal(200, h, tr, 5, nil)
	if e != nil || got.Status != 2 || got.Metadata.Get("Business") != "safe" {
		t.Fatal(got, e)
	}
	for _, tc := range []struct {
		h, tr   http.Header
		readErr error
	}{
		{h, tr, io.ErrUnexpectedEOF},
		{h, http.Header{"Business-Bin": {"!!"}}, nil},
		{h, http.Header{"Grpc-Status": {"00"}}, nil},
		{h, http.Header{"Grpc-Status": {"0", "0"}}, nil},
		{http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, http.Header{"Grpc-Status": {"0"}}, nil},
	} {
		if _, e := grpcResponseTerminal(200, tc.h, tc.tr, 5, tc.readErr); e == nil {
			t.Fatal("failure hidden by absent/invalid status", tc)
		}
	}
}
