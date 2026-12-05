package core

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"testing"
)

func grpcGzipTestFrame(t *testing.T, payload []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	if _, err := z.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	frame := []byte{1, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(frame[1:], uint32(compressed.Len()))
	return append(frame, compressed.Bytes()...)
}

func TestGRPCGzipThroughTLSBackend(t *testing.T) {
	// A protobuf wire fixture for grpc.health.v1.Health Check: service "happy";
	// response enum SERVING (1). Compression framing is independent of Happy.
	reqBody := grpcGzipTestFrame(t, []byte{10, 5, 'h', 'a', 'p', 'p', 'y'})
	answer := grpcGzipTestFrame(t, []byte{8, 1})
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, reqBody) || r.URL.Path != "/grpc.health.v1.Health/Check" || r.Header.Get("Grpc-Encoding") != "gzip" || r.Header.Get("Grpc-Accept-Encoding") != "identity,gzip" {
			t.Error("upstream did not get negotiated, byte-exact health request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/grpc+proto")
		w.Header().Set("Grpc-Encoding", "gzip")
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = w.Write(answer)
		w.Header().Set("Grpc-Status", "0")
	}))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	cc := grpcTestConn(t, rt.address())
	req, err := http.NewRequest("POST", "http://"+rt.address()+"/grpc.health.v1.Health/Check", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Te", "trailers")
	req.Header.Set("Grpc-Encoding", "gzip")
	req.Header.Set("Grpc-Accept-Encoding", "gzip")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(got, answer) || grpcRuntimeStatus(resp) != "0" || resp.Header.Get("Grpc-Encoding") != "gzip" {
		t.Fatalf("expected compressed success, got status %q encoding %q body %x, err %v", grpcRuntimeStatus(resp), resp.Header.Get("Grpc-Encoding"), got, err)
	}
}

func TestGRPCCompressedReplyRequiresClientOffer(t *testing.T) {
	reply := grpcGzipTestFrame(t, []byte("reply"))
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Grpc-Accept-Encoding"); got != "identity" {
			t.Error("advertised unsupported compression", got)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Encoding", "gzip")
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = w.Write(reply)
		w.Header().Set("Grpc-Status", "0")
	}))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	cc := grpcTestConn(t, rt.address())
	resp := grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(grpcRuntimeFrame("call")))
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || len(b) != 0 || grpcRuntimeStatus(resp) != "13" || resp.Header.Get("Grpc-Encoding") != "" {
		t.Fatalf("unsupported encoded reply reached client: status %s, %x, %v", grpcRuntimeStatus(resp), b, err)
	}
}

func TestGRPCGzipStagingAndBudgets(t *testing.T) {
	valid := grpcGzipTestFrame(t, []byte("message"))
	mixed := append(append([]byte(nil), valid...), grpcRuntimeFrame("plain")...)
	badChecksum := append([]byte(nil), valid...)
	badChecksum[len(badChecksum)-8] ^= 1
	trailing := append(append([]byte(nil), valid...), 0)
	binary.BigEndian.PutUint32(trailing[1:5], uint32(len(trailing)-5))
	large := grpcGzipTestFrame(t, bytes.Repeat([]byte("a"), grpcMessageBytes+1))
	// Five successful messages consume just over 15 MiB decoded; the sixth
	// would cross the stream limit while compressed bytes still fit.
	threeMiB := grpcGzipTestFrame(t, bytes.Repeat([]byte("a"), 3<<20))
	six := bytes.Repeat(threeMiB, 6)
	for _, tc := range []struct {
		name      string
		in, want  []byte
		allow     bool
		wantLimit bool
		wantErr   bool
	}{
		{"mixed", mixed, mixed, true, false, false},
		{"no declaration", valid, nil, false, false, true},
		{"bad checksum", badChecksum, nil, true, false, true},
		{"trailing bytes", trailing, nil, true, false, true},
		{"truncated", valid[:len(valid)-1], nil, true, false, true},
		{"decoded message cap", large, nil, true, true, true},
		{"decoded stream cap", six, bytes.Repeat(threeMiB, 5), true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			stats, err := grpcCopyEncodedMessages(&b, bytes.NewReader(tc.in), tc.allow)
			if (err != nil) != tc.wantErr || errors.Is(err, errGRPCLimit) != tc.wantLimit || !bytes.Equal(b.Bytes(), tc.want) || stats.PartialOutput {
				t.Fatalf("wrong result: wrote %d (want %d), partial %v, err %v", b.Len(), len(tc.want), stats.PartialOutput, err)
			}
		})
	}
}
