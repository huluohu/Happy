package mcpcatalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProtectedReviewedMCPToolPinnedTLSAndSingleCall(t *testing.T) {
	const bearer = "synthetic-read-only-credential"
	for _, mode := range []string{"ok", "redirect", "uncertain", "rejected", "wrongRoot", "echo"} {
		t.Run(mode, func(t *testing.T) {
			var escaped atomic.Int32
			elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				escaped.Add(1)
				w.WriteHeader(200)
			}))
			defer elsewhere.Close()
			var mu sync.Mutex
			var seen []string
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					ID     int
					Method string
					Params map[string]json.RawMessage
				}
				if r.TLS == nil || r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+bearer ||
					r.Header.Get("Cookie") != "" || json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("wrong authorized resource request")
					w.WriteHeader(400)
					return
				}
				mu.Lock()
				seen = append(seen, body.Method)
				mu.Unlock()
				var result string
				switch body.Method {
				case "server/discover":
					if mode == "redirect" {
						http.Redirect(w, r, elsewhere.URL+"/mcp", http.StatusTemporaryRedirect)
						return
					}
					if mode == "rejected" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					result = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
				case "tools/list":
					result = `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
				case "tools/call":
					if body.Params["name"] == nil || string(body.Params["arguments"]) != "{}" || string(body.Params["name"]) != `"version_info"` {
						t.Error("unexpected call")
					}
					if mode == "uncertain" {
						c, _, e := w.(http.Hijacker).Hijack()
						if e == nil {
							c.Close()
						}
						return
					}
					out := "owned version"
					if mode == "echo" {
						out = bearer
					}
					result = fmt.Sprintf(`{"resultType":"complete","content":[{"type":"text","text":%q}]}`, out)
				default:
					t.Error("unexpected method")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, body.ID, result)
			}))
			defer provider.Close()
			root := provider.Certificate()
			if mode == "wrongRoot" {
				pub, key, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				now := time.Now()
				template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unrelated fixture root"},
					NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
					IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
				raw, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
				if e != nil {
					t.Fatal(e)
				}
				root, e = x509.ParseCertificate(raw)
				if e != nil {
					t.Fatal(e)
				}
			}
			handle, e := NewProtectedCatalog(provider.URL+"/mcp", root, bearer)
			if e != nil {
				t.Fatal(e)
			}
			output, e := handle.CallReviewed(t.Context(), "version_info")
			if mode == "ok" {
				if e != nil || output != "owned version" {
					t.Fatal("expected confirmed output", e)
				}
			} else if e == nil || output != "" {
				t.Fatal("failed or untrusted result published", e)
			}
			want := []string{"server/discover", "tools/list", "tools/call"}
			if mode == "redirect" || mode == "rejected" {
				want = want[:1]
			}
			if mode == "wrongRoot" {
				want = nil
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(seen, want) || escaped.Load() != 0 {
				t.Fatalf("unexpected dispatches: %v", seen)
			}
		})
	}
}

func TestProtectedPrivateMCPAdmitsStandardHTTPSAndPinsAuthority(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	origin := "https://192.168.12.36:443/mcp"
	p, e := NewNativeProtectedCatalog(origin, owned.Certificate(), "isolated-synthetic-access", true)
	if e != nil {
		t.Fatalf("private HTTPS provider on port 443 should be available: %v", e)
	}
	if p.address != "192.168.12.36:443" || p.name != "192.168.12.36" || p.Authority() != p.address || p.roots == nil {
		t.Fatal("MCP standard HTTPS lost its fixed dial/authority binding")
	}
	for _, endpoint := range []string{"https://192.168.12.36:80/mcp", "https://127.0.0.1:443/mcp", "https://169.254.169.254:443/mcp", "https://8.8.8.8:443/mcp"} {
		if _, e := NewNativeProtectedCatalog(endpoint, owned.Certificate(), "isolated-synthetic-access", true); e == nil {
			t.Errorf("private MCP allowed an out-of-scope source: %s", endpoint)
		}
	}
}
