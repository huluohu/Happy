package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOIDCInputRejectsDuplicatePinKeysAndAliases(t *testing.T) {
	for _, raw := range []string{`{"pins":{"https://issuer.invalid/keys":["127.0.0.1"],"https://issuer.invalid/keys":["127.0.0.2"]}}`, `{"Pins":{}}`, `{"pins":null}`, `{"pins":{}} {"pins":{}}`, `{"pins":{"x":["\ud800"]}}`} {
		r := httptest.NewRequest("POST", "http://localhost/api/oidc/provider-preview", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		var v struct {
			Pins map[string][]string `json:"pins"`
		}
		if decodeOIDCInput(w, r, &v) {
			t.Errorf("accepted %s", raw)
		}
	}
	r := httptest.NewRequest("POST", "http://localhost/api/oidc/provider-preview", strings.NewReader(`{"pins":{"https://issuer.invalid/keys":["127.0.0.1"]}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	var v struct {
		Pins map[string][]string `json:"pins"`
	}
	if !decodeOIDCInput(w, r, &v) {
		t.Fatal(w.Body.String())
	}
}
