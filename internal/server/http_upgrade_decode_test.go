package server

import (
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrontendUpgradeSpecRejectsAmbiguousPlaintextPolicy(t *testing.T) {
	for _, body := range []string{
		`{"name":"x","httpPlaintext":{"mode":"deny","mode":"inherit","query":"preserve"}}`,
		`{"name":"x","httpPlaintext":{"Mode":"deny","query":""}}`,
		`{"name":"x","httpPlaintext":null}`,
		`{"name":"x","httpPlaintext":{"mode":"deny","query":"","unknown":1}}`,
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/preview", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		var spec core.Spec
		if decode(w, r, &spec) {
			t.Fatal("ambiguous typed policy accepted", body)
		}
	}
}

func TestFrontendUpgradePreservesLegacySpecNullableFields(t *testing.T) {
	for _, body := range []string{
		`{"name":"legacy","httpCORS":null}`,
		`{"name":"legacy","network":null}`,
		`{"name":"legacy","httpResponseHeaders":null}`,
		`{"name":"legacy","httpCORS":null,"network":null,"httpResponseHeaders":null,"httpPlaintext":{"mode":"deny","query":""}}`,
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/preview", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		var spec core.Spec
		if !decode(w, r, &spec) {
			t.Fatal("legacy nullable field rejected", body, w.Code)
		}
		if spec.HTTPCORS != nil || spec.Network != nil || spec.HTTPResponseHeaders != nil {
			t.Fatal("null did not clear optional policy")
		}
	}
}
