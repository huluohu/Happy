package core

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestMCPProtectedInputPreviewPersistsPrivateNetworkSelectionWithoutDialing(t *testing.T) {
	root := httptest.NewTLSServer(http.NotFoundHandler())
	defer root.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "selection.json")
	cfg := map[string]any{
		"version": 1, "state": "connected", "endpoint": "https://192.168.12.36:443/mcp",
		"rootPEM":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Certificate().Raw})),
		"accessToken": "owned-synthetic-input-token", "publicClientId": "owned-reader",
		"revocationEndpoint": "https://192.168.12.36:443/oauth/revoke",
	}
	rewrite := func() {
		t.Helper()
		raw, _ := json.Marshal(cfg)
		if e := os.WriteFile(input, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	rewrite()
	if _, _, e := PreviewMCPProtectedInput(input); e == nil {
		t.Fatal("private peer not explicitly authorized")
	}
	cfg["privateLan"] = true
	rewrite()
	host, original, e := PreviewMCPProtectedInput(input)
	if host != "192.168.12.36:443" || e != nil {
		t.Fatal("wrong pinned address for owner review", e)
	}
	revoke, revision, e := PreviewMCPProtectedRevocation(input)
	if e != nil || revoke != cfg["revocationEndpoint"] || revision != original {
		t.Fatal("review did not bind exact private configuration", e)
	}
	cfg["revocationEndpoint"] = "https://192.168.12.37:443/oauth/revoke"
	rewrite()
	if _, _, e := PreviewMCPProtectedRevocation(input); e == nil {
		t.Fatal("different authority was accepted for provider revocation")
	}
}

func TestOAuthProtectedAccessExpiresBeforeNewCallsButCanDisconnect(t *testing.T) {
	var requests atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(500)
	}))
	defer provider.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "oauth.json")
	cfg := map[string]any{
		"version": 1, "state": "connected", "endpoint": provider.URL + "/mcp",
		"rootPEM":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})),
		"accessToken": "owned-expired-fixture-token", "accessExpiresAt": time.Now().Add(-time.Minute).Unix(),
	}
	raw, _ := json.Marshal(cfg)
	if e := os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	_, auth, e := PreviewMCPProtectedInput(input)
	if e != nil {
		t.Fatal("valid expired record should still be removable", e)
	}
	if _, e = CallMCPProtectedInput(t.Context(), input, auth, "fixture"); e == nil || e.Error() != "mcp_protected_access_expired" {
		t.Fatal("expired OAuth access was not fenced", e)
	}
	if _, _, e = ListMCPProtectedInput(t.Context(), input, auth); e == nil || e.Error() != "mcp_protected_access_expired" {
		t.Fatal("expired OAuth catalog listing was not fenced", e)
	}
	if _, _, e = ListMCPProtectedResourceNames(t.Context(), input, auth); e == nil || e.Error() != "mcp_protected_access_expired" {
		t.Fatal("expired resource discovery was not fenced", e)
	}
	if e = DisconnectMCPProtectedInput(t.Context(), input, auth); e != nil || requests.Load() != 0 {
		t.Fatal("expired OAuth disconnect failed or sent network", e, requests.Load())
	}
}
