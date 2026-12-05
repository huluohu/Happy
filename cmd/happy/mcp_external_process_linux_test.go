//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeExternalMCPDashboardRealHTTPSAndDurableRevoke(t *testing.T) {
	testNativeExternalMCPDashboard(t, false, false, false, false)
}

func TestNativeExternalMCPStandardSessionCallAndDurableRevoke(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, false, false, false)
}

func TestNativeExternalMCPNamedPrivateProfileCanReviewAndDisconnect(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, true, false, false)
}

func TestNativeExternalMCPExpiredProfilePreservesOnlyCleanup(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, false, true, false)
}

func TestNativeExternalMCPReviewedMetadataPagination(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, false, false, true)
}

func TestNativeExternalMCPStandardToolResponseLostWithoutReplay(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, false, false, false, externalMCPFixtureOptions{dropToolResponse: true})
}

func TestNativeExternalMCPPinnedJuneStandardLifecycle(t *testing.T) {
	testNativeExternalMCPDashboard(t, true, false, false, false, externalMCPFixtureOptions{protocol: "2025-06-18"})
}

func TestNativeExternalMCPAssistantResourceResults(t *testing.T) {
	if os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_BROWSER") == "" || os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_CHROMIUM") == "" {
		t.Skip("owned Chromium witness not configured")
	}
	for _, mode := range []string{"resource-result", "resource-mixed-result", "resource-replaced-result", "resource-lost-result"} {
		t.Run(mode, func(t *testing.T) {
			testNativeExternalMCPDashboard(t, true, false, false, false, externalMCPFixtureOptions{resourceBrowser: mode})
		})
	}
}

func TestNativeExternalMCPAssistantLocalDisconnect(t *testing.T) {
	if os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_BROWSER") == "" || os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_CHROMIUM") == "" {
		t.Skip("owned Chromium witness not configured")
	}
	for _, mode := range []struct {
		name    string
		expired bool
	}{{"active", false}, {"expired", true}} {
		t.Run(mode.name, func(t *testing.T) {
			testNativeExternalMCPDashboard(t, true, false, mode.expired, false, externalMCPFixtureOptions{assistantLocalDisconnect: true})
		})
	}
}

type externalMCPFixtureOptions struct {
	protocol                 string
	dropToolResponse         bool
	resourceBrowser          string
	assistantLocalDisconnect bool
}

func testNativeExternalMCPDashboard(t *testing.T, standard, named, expired, paginated bool, options ...externalMCPFixtureOptions) {
	version := "2025-11-25"
	dropToolResponse := false
	resourceBrowser := ""
	assistantLocalDisconnect := false
	if len(options) > 0 {
		dropToolResponse = options[0].dropToolResponse
		resourceBrowser = options[0].resourceBrowser
		assistantLocalDisconnect = options[0].assistantLocalDisconnect
		if options[0].protocol != "" {
			version = options[0].protocol
		}
	}
	readScenario := standard && !paginated && !named && !expired
	const token = "owner-mcp-fixture-access-token"
	const password = "owned management external MCP fixture passphrase"
	const username = "mcp-dashboard"
	const route = "/api/mcp/external"
	const namedEndpoint = "https://mcp.site.test:443"
	const namedRoute = "192.168.12.36"
	var mu sync.Mutex
	var methods []string
	var lostPlanID string
	browserWitness := os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_BROWSER")
	assistantBrowser := os.Getenv("HAPPY_EXTERNAL_MCP_ASSISTANT") == "1"
	browserEnabled := browserWitness != "" && (dropToolResponse || resourceBrowser != "" || assistantLocalDisconnect || assistantBrowser && readScenario)
	const sid = "owner-isolated-streamable-session"
	const cursor = "opaque-provider-cursor/2+="
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if browserEnabled && r.Method == http.MethodGet && r.URL.Path == "/fixture-tool-observation" {
			calls := 0
			for _, method := range methods {
				if method == "tools/call" {
					calls++
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"tools": calls, "requests": len(methods)})
			return
		}
		if resourceBrowser != "" && r.Method == http.MethodGet && r.URL.Path == "/fixture-resource-observation" {
			var reads, lists int
			for _, method := range methods {
				switch method {
				case "resources/list":
					lists++
				case "resources/read":
					reads++
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"reads": reads, "lists": lists, "requests": len(methods)})
			return
		}
		if r.URL.Path == "/revoke" {
			if r.ParseForm() != nil || r.PostForm.Get("token") != token || r.PostForm.Get("token_type_hint") != "access_token" || r.Header.Get("Authorization") != "" {
				t.Error("unbound revocation")
			}
			methods = append(methods, "revoke")
			w.WriteHeader(http.StatusOK)
			return
		}
		if standard && r.Method == http.MethodDelete {
			if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token ||
				r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != version {
				t.Error("wrong session cleanup")
			}
			methods = append(methods, "close")
			w.WriteHeader(204)
			return
		}
		var v struct {
			ID     int
			Method string
			Params map[string]json.RawMessage
		}
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || json.NewDecoder(r.Body).Decode(&v) != nil {
			t.Error("unexpected provider contact")
			w.WriteHeader(400)
			return
		}
		methods = append(methods, v.Method)
		if standard && v.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != version) {
			t.Error("wrong negotiated session or protocol")
			w.WriteHeader(400)
			return
		}
		var result string
		switch v.Method {
		case "initialize":
			if !standard || string(v.Params["protocolVersion"]) != fmt.Sprintf("%q", version) {
				t.Error("unexpected standard initialization")
			}
			w.Header().Set("Mcp-Session-Id", sid)
			result = fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"fixture","version":"1"}}`, version)
		case "notifications/initialized":
			if !standard || v.ID != 0 {
				t.Error("unexpected initialized notification")
			}
			w.WriteHeader(202)
			return
		case "server/discover":
			if standard {
				t.Error("standard profile attempted a different protocol")
			}
			result = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
		case "tools/list":
			result = `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
			if paginated {
				if v.ID == 2 && len(v.Params) == 0 {
					result = strings.TrimSuffix(result, "}") + fmt.Sprintf(`,"nextCursor":%q}`, cursor)
				} else if v.ID == 3 && len(v.Params) == 1 && string(v.Params["cursor"]) == fmt.Sprintf("%q", cursor) {
					result = strings.Replace(result, "version_info", "release_info", 1)
				} else {
					t.Error("wrong opaque cursor or list reply id")
					w.WriteHeader(400)
					return
				}
			}
		case "resources/list":
			if !standard || len(v.Params) != 0 || v.ID != 2 {
				t.Error("unexpected resource discovery")
				w.WriteHeader(400)
				return
			}
			result = fmt.Sprintf(`{"resources":[{"name":"运行说明","uri":"fixture://private/owned","description":"not for management"},{"name":%q,"uri":"fixture://private/secret"}],"nextCursor":%q}`, token, cursor)
			if readScenario {
				result = `{"resources":[{"name":"运行说明","uri":"fixture://private/owned","mimeType":"text/plain","description":"not for management"}]}`
				if resourceBrowser != "" {
					result = strings.TrimSuffix(result, "]}") + `,{"name":"另一份资料","uri":"fixture://private/other","mimeType":"text/plain"}]}`
				}
			}
		case "resources/read":
			if !readScenario || v.ID != 3 || len(v.Params) != 1 || string(v.Params["uri"]) != `"fixture://private/owned"` {
				t.Error("unbound resource read")
				w.WriteHeader(400)
				return
			}
			result = `{"contents":[{"uri":"fixture://private/owned","mimeType":"text/plain","text":"owned plain text <literal>"}]}`
			const other = `{"uri":"fixture://private/other","mimeType":"text/plain","text":"owned synthetic sibling marker"}`
			switch resourceBrowser {
			case "resource-mixed-result":
				result = strings.TrimSuffix(result, "]}") + "," + other + "]}"
			case "resource-replaced-result":
				result = `{"contents":[` + other + "]}"
			case "resource-lost-result":
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error("owned resource fixture could not drop the response", err)
					w.WriteHeader(500)
					return
				}
				_ = conn.Close()
				return
			}

		case "tools/call":
			if paginated {
				t.Error("metadata unexpectedly dispatched a tool")
				w.WriteHeader(400)
				return
			}
			if string(v.Params["name"]) != `"version_info"` || string(v.Params["arguments"]) != "{}" {
				t.Error("unbound tool")
				w.WriteHeader(400)
				return
			}
			if dropToolResponse {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error("owned fixture could not drop the response", err)
					w.WriteHeader(500)
					return
				}
				_ = conn.Close()
				return
			}
			result = `{"resultType":"complete","content":[{"type":"text","text":"owned result over TLS"}]}`
		default:
			t.Error("unreviewed outbound method", v.Method)
			w.WriteHeader(400)
			return
		}
		if standard {
			result = strings.Replace(result, `"resultType":"complete",`, "", 1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, v.ID, result)
	}))
	defer provider.Close()
	checkSequence := func(want []string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !reflect.DeepEqual(methods, want) {
			t.Fatalf("wire methods %v, want %v", methods, want)
		}
	}
	base := t.TempDir()
	data, configDir := filepath.Join(base, "data"), filepath.Join(base, "private-mcp")
	for _, dir := range []string{data, configDir} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	profile := filepath.Join(configDir, "provider.json")
	sourcePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	connection := map[string]any{"version": 1, "state": "connected", "endpoint": provider.URL + "/mcp", "rootPEM": string(sourcePEM), "accessToken": token, "revocationEndpoint": provider.URL + "/revoke", "publicClientId": "fixture-client"}
	if standard {
		connection["protocol"] = version
	}
	if named {
		connection["endpoint"] = namedEndpoint + "/mcp"
		connection["revocationEndpoint"] = namedEndpoint + "/revoke"
		connection["privateLan"] = true
		connection["privateIP"] = namedRoute
	}
	if expired {
		connection["accessExpiresAt"] = time.Now().Add(-time.Minute).Unix()
	}
	raw, _ := json.Marshal(connection)
	if e := os.WriteFile(profile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ca := reloadCA(t, 1)
	tlsBytes, _ := ca.material(t, 2, time.Now().Add(time.Hour))
	tlsInput := filepath.Join(data, "tls-input.json")
	if e := os.WriteFile(tlsInput, tlsBytes, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned external MCP fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: username, DisplayName: "MCP owner"}, password)
	if e == nil {
		_, e = local.Execute(plan.ID, true)
	}
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	for _, step := range []string{"review-and-revoke", "restart-after-revoke", "default-off"} {
		t.Run(step, func(t *testing.T) {
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			addr := ln.Addr().String()
			_, port, _ := net.SplitHostPort(addr)
			ln.Close()
			origin := "https://localhost:" + port
			budget := 15 * time.Second
			if browserEnabled {
				budget = 60 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			args := []string{"--data=" + data, "--listen=" + addr, "--management-origin=" + origin, "--management-tls-input=" + tlsInput}
			if step != "default-off" {
				args = append(args, "--mcp-external-input="+profile, "--mcp-external-approved-tool=version_info")
			}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_EXTERNAL_MCP_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, args...)
			}
			log, e := os.Create(filepath.Join(t.TempDir(), "native.log"))
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() {
				_ = cmd.Process.Signal(os.Interrupt)
				select {
				case <-done:
				case <-time.After(time.Second):
					cancel()
					<-done
				}
				if t.Failed() {
					out, _ := os.ReadFile(log.Name())
					t.Log(string(out))
				}
			}()
			roots := x509.NewCertPool()
			roots.AddCert(ca.cert)
			jar, _ := cookiejar.New(nil)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, DialContext: func(c context.Context, _ string, authority string) (net.Conn, error) {
				if authority != "localhost:"+port {
					return nil, fmt.Errorf("unexpected management authority")
				}
				return (&net.Dialer{}).DialContext(c, "tcp4", addr)
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Jar: jar, Timeout: 4 * time.Second}
			deadline := time.Now().Add(4 * time.Second)
			for {
				res, e := client.Get(origin + "/api/auth/mode")
				if e == nil {
					res.Body.Close()
					if res.StatusCode == 200 {
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatalf("management not ready: %v", e)
				}
				time.Sleep(30 * time.Millisecond)
			}
			stamp, owner := "", ""
			req := func(path string, value any, want int) []byte {
				t.Helper()
				method := "GET"
				var body io.Reader
				if value != nil {
					v, _ := json.Marshal(value)
					body = bytes.NewReader(v)
					method = "POST"
				}
				r, e := http.NewRequestWithContext(ctx, method, origin+path, body)
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Origin", origin)
				if value != nil {
					r.Header.Set("Content-Type", "application/json")
				}
				if stamp != "" {
					r.Header.Set("X-Happy-Session", stamp)
					r.Header.Set("X-Happy-Owner", owner)
				}
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				b, e := io.ReadAll(io.LimitReader(res.Body, 16384))
				if e != nil || res.StatusCode != want || bytes.Contains(b, []byte(token)) || bytes.Contains(b, []byte(profile)) || bytes.Contains(b, []byte(sid)) || bytes.Contains(b, []byte(cursor)) {
					t.Fatalf("%s: status=%d body=%q expected=%d err=%v", path, res.StatusCode, b, want, e)
				}
				return b
			}
			req(route, nil, 403)
			req("/api/login", map[string]string{"username": username, "password": password}, 200)
			var signed struct {
				SessionStamp string
				OwnerStamp   string
			}
			if e = json.Unmarshal(req("/api/state", nil, 200), &signed); e != nil || signed.SessionStamp == "" || signed.OwnerStamp == "" {
				t.Fatal("no management authority", e)
			}
			stamp, owner = signed.SessionStamp, signed.OwnerStamp
			after := []string{"server/discover", "tools/list", "server/discover", "tools/list", "tools/call", "revoke"}
			afterList, afterCall := 2, 5
			if standard {
				after = []string{"initialize", "notifications/initialized", "tools/list", "close",
					"initialize", "notifications/initialized", "tools/list", "tools/call", "close", "revoke"}
				afterList, afterCall = 4, 9
			}
			if paginated {
				after = []string{"initialize", "notifications/initialized", "tools/list", "tools/list", "close", "revoke"}
				afterList = 5
			}
			afterToolList := afterList
			afterResourceList := afterList
			if standard && !expired && !named {
				sequence := []string{"initialize", "notifications/initialized", "resources/list", "close"}
				after = append(append(append([]string{}, after[:afterList]...), sequence...), after[afterList:]...)
				afterList += len(sequence)
				afterCall += len(sequence)
				afterResourceList = afterList
				if readScenario {
					flow := append(append([]string{}, sequence...), "initialize", "notifications/initialized", "resources/list", "resources/read", "close")
					after = append(append(append([]string{}, after[:afterList]...), flow...), after[afterList:]...)
					afterList += len(flow)
					afterCall += len(flow)
				}
			}
			if expired {
				after = []string{"revoke"}
			}
			if named {
				after = nil // Named candidate does not contact the unowned example address.
			}
			if browserEnabled {
				after = []string{"initialize", "notifications/initialized", "tools/list", "tools/call", "close", "revoke"}
				if resourceBrowser != "" {
					list := []string{"initialize", "notifications/initialized", "resources/list", "close"}
					after = nil
					for i := 0; i < 4; i++ {
						after = append(after, list...)
					}
					after = append(after, "initialize", "notifications/initialized", "resources/list", "resources/read", "close", "revoke")
				}
				if assistantLocalDisconnect {
					after = nil // Local disconnect must never contact the registered source.
				}
				if step == "review-and-revoke" {
					checkSequence(nil)
					browserHome := filepath.Join(t.TempDir(), "browser")
					caPath := filepath.Join(t.TempDir(), "owned-management-root.pem")
					root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
					if err := os.WriteFile(caPath, root, 0600); err != nil {
						t.Fatal(err)
					}
					mode := "tool-result"
					if dropToolResponse {
						mode = "dropped-result"
					} else if resourceBrowser != "" {
						mode = resourceBrowser
					} else if assistantLocalDisconnect {
						mode = "assistant-local-disconnect"
					}
					cmd := exec.CommandContext(ctx, "node", browserWitness, origin, provider.URL, mode, "initial", browserHome, os.Getenv("HAPPY_EXTERNAL_MCP_LOSS_CHROMIUM"), "certutil", caPath)
					peerTrust := filepath.Join(t.TempDir(), "owned-peer-root.pem")
					if err := os.WriteFile(peerTrust, sourcePEM, 0600); err != nil {
						t.Fatal(err)
					}
					cmd.Env = append(os.Environ(), "OWNED_MCP_TEST_PASSWORD="+password, "OWNED_MCP_TEST_USERNAME="+username, "NODE_EXTRA_CA_CERTS="+peerTrust)
					if assistantBrowser || resourceBrowser != "" || assistantLocalDisconnect {
						cmd.Env = append(cmd.Env, "OWNED_MCP_TEST_ENTRY=assistant")
					}
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("Chromium witness: %v\n%s", err, out)
					}
					t.Log(string(out))
					id, err := os.ReadFile(filepath.Join(browserHome, "owned-approval-id"))
					if err != nil || len(id) != 48 {
						t.Fatalf("browser approval capture: %v", err)
					}
					lostPlanID = string(id)
					if assistantLocalDisconnect {
						persisted, err := os.ReadFile(profile)
						if err != nil || !bytes.Contains(persisted, []byte(`"state":"disconnected"`)) ||
							bytes.Contains(persisted, []byte(token)) || bytes.Contains(persisted, []byte(provider.URL)) {
							t.Fatal("persisted disconnect marker did not replace the original connection and credential")
						}
					}
					checkSequence(after)
					return
				}
			}
			if step == "default-off" {
				req(route, nil, 404)
				checkSequence(after)
				return
			}
			if step == "restart-after-revoke" {
				status := req(route, nil, 200)
				if !bytes.Contains(status, []byte(`"state":"disconnected"`)) {
					t.Fatal(string(status))
				}
				req(route+"/preview", map[string]string{"action": "list"}, 409)
				if assistantLocalDisconnect {
					for _, action := range []string{"disconnect", "resources", "revoke"} {
						req(route+"/preview", map[string]string{"action": action}, 409)
					}
				}
				if dropToolResponse || browserEnabled {
					req(route+"/preview", map[string]string{"action": "call"}, 409)
					req(route+"/execute", map[string]any{"planId": lostPlanID, "confirm": true}, 409)
				}
				checkSequence(after)
				return
			}
			state := req(route, nil, 200)
			if named {
				if !bytes.Contains(state, []byte(namedEndpoint+"/mcp")) || !bytes.Contains(state, []byte(namedRoute)) {
					t.Fatal("missing named status", string(state))
				}
				var preview struct{ ID, Target, PrivateIP string }
				data := req(route+"/preview", map[string]string{"action": "revoke"}, 200)
				if json.Unmarshal(data, &preview) != nil || preview.ID == "" || preview.Target != namedEndpoint+"/revoke" || preview.PrivateIP != namedRoute {
					t.Fatal("wrong named revocation review", string(data))
				}
				req(route+"/cancel", map[string]string{"planId": preview.ID}, 200)
				data = req(route+"/preview", map[string]string{"action": "disconnect"}, 200)
				if json.Unmarshal(data, &preview) != nil || preview.ID == "" || preview.Target != namedEndpoint+"/mcp" || preview.PrivateIP != namedRoute {
					t.Fatal("wrong named disconnect review", string(data))
				}
				req(route+"/execute", map[string]any{"planId": preview.ID, "confirm": true}, 200)
				checkSequence(nil)
				return
			}
			if !bytes.Contains(state, []byte(provider.URL+"/mcp")) {
				t.Fatal("no external connection", string(state))
			}
			checkSequence(nil)
			review := func(action string) string {
				t.Helper()
				var plan struct{ ID, Target string }
				b := req(route+"/preview", map[string]string{"action": action}, 200)
				if e := json.Unmarshal(b, &plan); e != nil || plan.ID == "" || plan.Target == "" {
					t.Fatal("bad review", string(b))
				}
				return plan.ID
			}
			run := func(id string, code int) []byte {
				return req(route+"/execute", map[string]any{"planId": id, "confirm": true}, code)
			}
			if expired {
				if !bytes.Contains(state, []byte(`"accessExpired":true`)) {
					t.Fatal("missing expired connection status", string(state))
				}
				for _, action := range []string{"list", "call", "resources"} {
					if body := req(route+"/preview", map[string]string{"action": action}, 409); !bytes.Contains(body, []byte("mcp_external_access_expired")) {
						t.Fatal("incorrect expired-access response", string(body))
					}
				}
				id := review("revoke")
				checkSequence(nil)
				if b := run(id, 200); !bytes.Contains(b, []byte("provider_request_accepted")) {
					t.Fatal("explicit revoke after expiry", string(b))
				}
				run(id, 409)
				checkSequence(after)
				return
			}
			id := review("list")
			checkSequence(nil)
			if b := run(id, 200); !bytes.Contains(b, []byte("version_info")) || paginated && (!bytes.Contains(b, []byte("release_info")) || !bytes.Contains(b, []byte(`"limited":false`))) {
				t.Fatal("tool names", string(b))
			}
			run(id, 409)
			checkSequence(after[:afterToolList])
			if standard {
				if !bytes.Contains(state, []byte(`"resourceNames":true`)) {
					t.Fatal("standard profile does not advertise resource name listing", string(state))
				}
				resourceReview := review("resources")
				checkSequence(after[:afterToolList])
				b := run(resourceReview, 200)
				if !bytes.Contains(b, []byte(`"state":"resources_listed"`)) || !bytes.Contains(b, []byte(`"names":["运行说明"]`)) ||
					bytes.Contains(b, []byte(`"limited":true`)) == readScenario || bytes.Contains(b, []byte("fixture://")) || bytes.Contains(b, []byte("not for management")) {
					t.Fatal("invalid resource inventory receipt", string(b))
				}
				run(resourceReview, 409)
				checkSequence(after[:afterResourceList])
				if readScenario {
					var plan struct{ ID, Target, Resource, ResourceURI string }
					b = req(route+"/preview", map[string]string{"action": "resource-preview", "resource": "运行说明"}, 200)
					if json.Unmarshal(b, &plan) != nil || plan.ID == "" || plan.Resource != "运行说明" || plan.ResourceURI != "" {
						t.Fatal("invalid offline resource plan", string(b))
					}
					checkSequence(after[:afterResourceList])
					firstID := plan.ID
					b = run(firstID, 200)
					if json.Unmarshal(b, &plan) != nil || plan.ID == firstID || plan.ResourceURI != "fixture://private/owned" {
						t.Fatal("missing exact resource read plan", string(b))
					}
					run(firstID, 409)
					checkSequence(after[:afterResourceList+4])
					b = run(plan.ID, 200)
					var text struct{ State, Resource, Text string }
					if json.Unmarshal(b, &text) != nil || text.State != "resource_read" || text.Resource != "运行说明" || text.Text != "owned plain text <literal>" {
						t.Fatal("resource text missing", string(b))
					}
					run(plan.ID, 409)
					checkSequence(after[:afterList])
				}
			} else {
				req(route+"/preview", map[string]string{"action": "resources"}, 409)
				checkSequence(after[:afterToolList])
			}
			if paginated {
				id := review("revoke")
				checkSequence(after[:afterList])
				if b := run(id, 200); !bytes.Contains(b, []byte("provider_request_accepted")) {
					t.Fatal("explicit revoke", string(b))
				}
				run(id, 409)
				checkSequence(after)
				return
			}
			id = review("call")
			checkSequence(after[:afterList])
			if dropToolResponse {
				lostPlanID = id
				if b := run(id, 502); !bytes.Contains(b, []byte("mcp_external_call_unconfirmed")) {
					t.Fatal("dispatched call did not report uncertainty", string(b))
				}
				req(route, nil, 200)
			} else if b := run(id, 200); !bytes.Contains(b, []byte("owned result over TLS")) || !bytes.Contains(b, []byte("version_info")) {
				t.Fatal("approved call", string(b))
			}
			run(id, 409)
			checkSequence(after[:afterCall])
			id = review("revoke")
			checkSequence(after[:afterCall])
			if b := run(id, 200); !bytes.Contains(b, []byte("provider_request_accepted")) {
				t.Fatal("revoke", string(b))
			}
			run(id, 409)
			checkSequence(after)
		})
	}
}
