package mcpcatalog

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProtectedRevocationUsesOnlyExactSameOriginAndNeverFollowsRedirect(t *testing.T) {
	const token = "owned-opaque-access-token"
	var effects, escaped atomic.Int32
	trap := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escaped.Add(1)
		w.WriteHeader(200)
	}))
	defer trap.Close()
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effects.Add(1)
		if r.URL.Path != "/oauth/revoke" || r.Header.Get("Authorization") != "" ||
			r.ParseForm() != nil || r.PostForm.Get("token") != token {
			t.Error("unexpected revocation request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Location", trap.URL+"/oauth/revoke")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer provider.Close()
	h, err := NewProtectedCatalog(provider.URL+"/mcp", provider.Certificate(), token)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		trap.URL + "/oauth/revoke",
		strings.Replace(provider.URL, "https://", "http://", 1) + "/oauth/revoke",
		provider.URL + "/oauth/revoke?extra=1",
		provider.URL + "/mcp",
		provider.URL + "/oauth/../revoke",
		provider.URL + "/oauth/%72evoke",
		provider.URL + "/oauth/revoke#section",
	} {
		if err := h.RequestAccessTokenRevocation(t.Context(), invalid, "owned-client"); err == nil {
			t.Fatal("accepted a revocation target outside the selected endpoint")
		}
	}
	if effects.Load() != 0 || escaped.Load() != 0 {
		t.Fatal("invalid input contacted a listener")
	}
	if err := h.RequestAccessTokenRevocation(t.Context(), provider.URL+"/oauth/revoke", "owned-client"); err == nil ||
		effects.Load() != 1 || escaped.Load() != 0 {
		t.Fatal("unexpected request replay or redirect")
	}
}
