package core

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

func TestGRPCUpstreamHealthDoesNotConfuseStatusAndTransport(t *testing.T) {
	for _, tc := range []struct {
		name, code, want string
		frame            []byte
		initial          bool
	}{
		{"serving", "0", "serving", []byte{0, 0, 0, 0, 2, 8, 1}, false},
		{"not serving", "0", "not_serving", []byte{0, 0, 0, 0, 2, 8, 2}, false},
		{"unknown", "0", "unknown", []byte{0, 0, 0, 0, 0}, false},
		{"unimplemented", "12", "unimplemented", nil, true},
		{"grpc error", "14", "unavailable", nil, false},
		{"truncated", "0", "unavailable", []byte{0, 0, 0, 0, 2, 8}, false},
		{"non successful serving", "14", "unavailable", []byte{0, 0, 0, 0, 2, 8, 1}, false},
		{"second message", "0", "unavailable", []byte{0, 0, 0, 0, 2, 8, 1, 0, 0, 0, 0, 0}, false},
		{"missing trailers", "", "unavailable", []byte{0, 0, 0, 0, 2, 8, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Response{StatusCode: 200, ProtoMajor: 2, Header: http.Header{"Content-Type": {"application/grpc"}}, Trailer: make(http.Header), Body: io.NopCloser(bytes.NewReader(tc.frame))}
			if tc.code != "" {
				if tc.initial {
					r.Header.Set("Grpc-Status", tc.code)
				} else {
					r.Trailer.Set("Grpc-Status", tc.code)
				}
			}
			if got := grpcHealthResponse(r); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
