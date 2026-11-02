package server

import (
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrontendSNINestedNamesAreExactAndUnique(t *testing.T) {
	for _, raw := range []string{`{"certificates":[{"certificate":"a","Certificate":"b","hosts":["business.test"]}]}`, `{"certificates":[{"certificate":"a","certificate":"b","hosts":["business.test"]}]}`, `{"certificates":[{"certificate":"a","hosts":["business.test"],"Hosts":["second.test"]}]}`} {
		req := httptest.NewRequest("POST", "/api/http/tls/preview", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		var draft core.FrontendTLSDraft
		if decodeFrontendTLS(httptest.NewRecorder(), req, &draft) {
			t.Fatal("ambiguous nested certificate payload accepted")
		}
	}
}
