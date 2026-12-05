package mcpcatalog

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProtectedMCPPrivateLANMustBeExplicitAndSameAuthority(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	ca := owned.Certificate()
	const token = "owned-private-fixture-token"
	const private = "https://192.168.12.36:18443/mcp"
	if _, e := NewProtectedCatalog(private, ca, token); e == nil {
		t.Fatal("default local resource admitted a nonlocal peer")
	}
	p, e := NewNativeProtectedCatalog(private, ca, token, true)
	if e != nil || p.Authority() != "192.168.12.36:18443" || p.address != p.Authority() ||
		!p.ValidateRevocation("https://192.168.12.36:18443/oauth/revoke", "owned-client") ||
		p.ValidateRevocation("https://192.168.12.37:18443/oauth/revoke", "owned-client") {
		t.Fatal("literal address, or same-authority revoke binding, was not enforced", e)
	}
	client, close := p.makeClient()
	defer close()
	tr := client.Transport.(*http.Transport)
	if tr.TLSClientConfig.ServerName != "192.168.12.36" || tr.TLSClientConfig.InsecureSkipVerify ||
		tr.Proxy != nil || !tr.DisableKeepAlives {
		t.Fatal("private transport weakened TLS or destination scope")
	}
	if _, e := tr.DialContext(t.Context(), "tcp4", "192.168.12.37:18443"); e != ErrProtectedConfiguration {
		t.Fatal("transport accepted a different peer")
	}
	for _, forbidden := range []string{
		"https://127.0.0.1:18443/mcp", "https://169.254.169.254:18443/mcp",
		"https://8.8.8.8:18443/mcp", "https://[::ffff:192.168.12.36]:18443/mcp",
		"https://nas.test:18443/mcp", "http://192.168.12.36:18443/mcp",
	} {
		if _, e := NewNativeProtectedCatalog(forbidden, ca, token, true); e == nil {
			t.Fatal("private contract accepted an address outside the selected class", forbidden)
		}
	}
}

func TestProtectedMCPNamedPrivateRouteBindsDNSIdentityToOneLiteral(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	ca := owned.Certificate()
	const endpoint = "https://mcp.site.test:443/mcp"
	const token = "owned-private-fixture-token"
	for _, input := range []struct {
		url, ip string
		private bool
	}{
		{endpoint, "", true},
		{endpoint, "192.168.12.36", false},
		{endpoint, "127.0.0.1", true},
		{endpoint, "169.254.1.2", true},
		{endpoint, "8.8.8.8", true},
		{endpoint, "::ffff:192.168.12.36", true},
		{endpoint, "192.168.012.36", true},
		{"https://127.0.0.1:443/mcp", "192.168.12.36", true},
		{"https://mcp.site.test:53/mcp", "192.168.12.36", true},
	} {
		if _, e := NewPinnedProtectedCatalog(input.url, ca, token, input.private, input.ip, StandardToolCatalogProtocol); e == nil {
			t.Fatal("unexpected unrestricted route", input)
		}
	}
	p, e := NewPinnedProtectedCatalog(endpoint, ca, token, true, "192.168.12.36", StandardToolCatalogProtocol)
	if e != nil || p.Authority() != "mcp.site.test:443" || p.address != "192.168.12.36:443" {
		t.Fatal("named authority and private dial endpoint were not separately bound", e)
	}
	client, close := p.makeClient()
	defer close()
	tr := client.Transport.(*http.Transport)
	if tr.TLSClientConfig.ServerName != "mcp.site.test" || tr.TLSClientConfig.InsecureSkipVerify || tr.Proxy != nil ||
		!p.ValidateRevocation("https://mcp.site.test:443/oauth/revoke", "owned-client") ||
		p.ValidateRevocation("https://192.168.12.36:443/oauth/revoke", "owned-client") {
		t.Fatal("named TLS/revocation authority was lost")
	}
	if _, e := tr.DialContext(t.Context(), "tcp4", "192.168.12.36:443"); e != ErrProtectedConfiguration {
		t.Fatal("transport treated the private IP as an alternative HTTP/TLS authority", e)
	}
}

func TestProtectedMCPNamedPrivateRoutePresentsNamedTLSAndHTTPOnOwnedFixture(t *testing.T) {
	const token = "owned-private-fixture-token"
	const name = "example.com" // SAN on the standard-library owned test server certificate.
	var authority atomic.Value
	var mu sync.Mutex
	var methods []string
	revoked := false
	const session = "fresh-named-provider-session"
	owned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.TLS == nil || r.TLS.ServerName != name || r.Host != authority.Load() || r.Header.Get("Cookie") != "" {
			t.Error("named TLS or HTTP authority mismatch")
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/oauth/revoke" {
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("token") != token || r.Header.Get("Authorization") != "" {
				t.Error("wrong revocation scope")
				w.WriteHeader(400)
				return
			}
			methods = append(methods, "revoked")
			revoked = true
			w.WriteHeader(200)
			return
		}
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong tool scope")
			w.WriteHeader(400)
			return
		}
		if revoked {
			methods = append(methods, "denied")
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodDelete {
			if r.Header.Get("Mcp-Session-Id") != session {
				t.Error("wrong session close")
			}
			methods = append(methods, "close")
			w.WriteHeader(204)
			return
		}
		var in struct {
			ID     json.RawMessage
			Method string
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		methods = append(methods, in.Method)
		if in.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != session || r.Header.Get("Mcp-Protocol-Version") != StandardToolCatalogProtocol) {
			t.Error("wrong MCP session")
			w.WriteHeader(400)
			return
		}
		var result string
		switch in.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", session)
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}`
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			result = `{"tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
		case "tools/call":
			result = `{"content":[{"type":"text","text":"owned named provider result"}]}`
		default:
			t.Error("unexpected fallback or wire method", in.Method)
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, in.ID, result)
	}))
	defer owned.Close()
	address := strings.TrimPrefix(owned.URL, "https://")
	_, port, e := net.SplitHostPort(address)
	if e != nil {
		t.Fatal(e)
	}
	host := net.JoinHostPort(name, port)
	authority.Store(host)
	peer, e := NewPinnedProtectedCatalog("https://"+host+"/mcp", owned.Certificate(), token, true, "192.168.12.36", StandardToolCatalogProtocol)
	if e != nil || peer.address != "192.168.12.36:"+port {
		t.Fatal("no literal route", e)
	}
	// Exercise the exact production TLS and authority policy against our owned
	// in-process server, not against the RFC1918 example required by admission.
	peer.address = address
	if names, limited, e := peer.ListReviewedMetadata(t.Context()); e != nil || limited || !slices.Equal(names, []string{"version_info"}) {
		t.Fatal("named list", names, limited, e)
	}
	if text, e := peer.CallReviewed(t.Context(), "version_info"); e != nil || text != "owned named provider result" {
		t.Fatal("named call", text, e)
	}
	if e := peer.RequestAccessTokenRevocation(t.Context(), "https://"+host+"/oauth/revoke", "fixture-client"); e != nil {
		t.Fatal("named revoke", e)
	}
	if names, _, e := peer.ListReviewedMetadata(t.Context()); e == nil || len(names) != 0 {
		t.Fatal("owned fixture accepted the revoked token", names, e)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"initialize", "notifications/initialized", "tools/list", "close",
		"initialize", "notifications/initialized", "tools/list", "tools/call", "close", "revoked", "denied"}
	if !slices.Equal(methods, want) {
		t.Fatalf("unexpected request sequence %v", methods)
	}
}
