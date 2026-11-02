package server

import (
	"net/http"
	"strings"
	"testing"
)

// Pairing is an internal synthetic contract, not a new public capability.
func TestSignerPairHasNoPublicActivationOrSecretRoutes(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	before := request(s, http.MethodGet, "/api/state", "", cookie)
	if before.Code != http.StatusOK {
		t.Fatal(before.Code)
	}
	for _, path := range []string{"/api/certificates/signer-pair", "/api/certificates/reference-stage", "/api/signer-references/approve", "/api/signer-references/commit", "/api/signer-references/receipt", "/api/signer-references/recovered", "/api/signers", "/api/keys/import", "/api/tls/activate", "/api/tls/binding/preview", "/api/tls/binding/execute", "/api/tls/model/acquire", "/api/tls/memory/open", "/api/tls/memory/capability", "/api/credentials/unlock"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			w := request(s, method, path, `{"privateKey":"synthetic-private-sentinel","reference":"synthetic-ref-sentinel"}`, cookie)
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s %s status %d", method, path, w.Code)
			}
			if strings.Contains(w.Body.String(), "sentinel") {
				t.Fatal("input reflected")
			}
		}
	}
	w := request(s, http.MethodPost, "/api/certificates/inspect", `{"pem":"synthetic-public","privateKey":"synthetic-private-sentinel"}`, cookie)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "sentinel") {
		t.Fatal("private input not safely rejected", w.Code)
	}
	after := request(s, http.MethodGet, "/api/state", "", cookie)
	if after.Code != http.StatusOK || before.Body.String() != after.Body.String() {
		t.Fatal("unsupported capability changed public state")
	}
}
