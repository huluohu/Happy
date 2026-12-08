package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrontendManualCustodyExactHTTPInput(t *testing.T) {
	for _, row := range []struct {
		body   string
		accept bool
	}{
		{`{"action":"preview","listen":"127.0.0.1:18443","version":7}`, true},
		{`{"action":"install","listen":"127.0.0.1:18443","version":7,"review":"fixture","confirm":true,"keyPEM":"opaque test value"}`, true},
		{`{"action":"install","listen":"127.0.0.1:18443","version":7,"keyPEM":"one","keyPEM":"two"}`, false},
		{`{"Action":"preview","version":7}`, false},
		{`{"action":"preview","version":7,"unknown":""}`, false},
	} {
		req := httptest.NewRequest("POST", "/api/http/tls/manual-custody", strings.NewReader(row.body))
		req.Header.Set("Content-Type", "application/json")
		var input frontendManualCustodyInput
		if got := decodeFrontendTLS(httptest.NewRecorder(), req, &input); got != row.accept {
			t.Fatalf("decode result %v; want %v", got, row.accept)
		}
		if row.accept && (input.Listen != "127.0.0.1:18443" || input.Version != 7) {
			t.Fatal("known fields lost")
		}
	}
}
