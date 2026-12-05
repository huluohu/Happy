//go:build linux

package server

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExternalMCPReviewListRevokeAndNeverReplay(t *testing.T) {
	const bearer = "fixture-restricted-credential-only"
	var requests, revokes, toolCalls atomic.Int32
	var uncertainTool atomic.Bool
	p := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "POST" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected protocol request")
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/revoke" {
			if r.ParseForm() != nil || r.PostForm.Get("token") != bearer || r.PostForm.Get("client_id") != "fixture-client" {
				t.Error("wrong credential or scope")
				w.WriteHeader(400)
				return
			}
			revokes.Add(1)
			w.WriteHeader(503)
			return
		}
		var call struct {
			ID     int
			Method string
			Params map[string]json.RawMessage
		}
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+bearer || json.NewDecoder(r.Body).Decode(&call) != nil {
			t.Error("wrong provider request")
			w.WriteHeader(400)
			return
		}
		var result string
		switch call.Method {
		case "server/discover":
			result = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
		case "tools/list":
			result = `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true},"description":"untrusted injected fixture text"}]}`
		case "tools/call":
			if string(call.Params["name"]) != `"version_info"` || string(call.Params["arguments"]) != "{}" {
				t.Error("tool or parameters changed")
				w.WriteHeader(400)
				return
			}
			toolCalls.Add(1)
			if uncertainTool.Load() {
				w.WriteHeader(503)
				return
			}
			result = `{"resultType":"complete","content":[{"type":"text","text":"controlled provider result"}]}`
		default:
			t.Errorf("unexpected method %q", call.Method)
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, call.ID, result)
	}))
	defer p.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "provider.json")
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw})
	cfg := map[string]any{"version": 1, "state": "connected", "endpoint": p.URL + "/mcp", "rootPEM": string(root),
		"accessToken": bearer, "revocationEndpoint": p.URL + "/revoke", "publicClientId": "fixture-client"}
	put := func() {
		data, _ := json.Marshal(cfg)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put()
	s, owner, other := deviceHTTPSFixture(t, false)
	if e := s.ConfigureExternalMCP(path, "version_info"); e != nil {
		t.Fatal(e)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	if r := other.call(t, mcpExternalPath, nil); r.status != 403 {
		t.Fatal("anonymous", r.status)
	}
	deviceReviewPasswordLogin(t, other, "fixture-owner")
	expect := func(c *deviceHTTPSClient, suffix string, body any, status int) []byte {
		t.Helper()
		r := c.call(t, mcpExternalPath+suffix, body)
		if r.status != status || strings.Contains(string(r.body), bearer) || strings.Contains(string(r.body), "untrusted injected") ||
			strings.Contains(string(r.body), path) {
			t.Fatalf("%s status %d, want %d; body %q", suffix, r.status, status, r.body)
		}
		return r.body
	}
	expect(owner, "", nil, 200)
	if requests.Load() != 0 {
		t.Fatal("status contacted provider")
	}
	review := func(action string) mcpExternalReview {
		t.Helper()
		var result mcpExternalReview
		data := expect(owner, "/preview", map[string]string{"action": action}, 200)
		if json.Unmarshal(data, &result) != nil || result.ID == "" || result.Target == "" || result.Action != action {
			t.Fatal("invalid review", string(data))
		}
		return result
	}
	run := func(c *deviceHTTPSClient, id string, confirm bool, status int) []byte {
		t.Helper()
		return expect(c, "/execute", map[string]any{"planId": id, "confirm": confirm}, status)
	}
	cancelled := review("list")
	expect(other, "/cancel", map[string]string{"planId": cancelled.ID}, 409)
	expect(owner, "/cancel", map[string]string{"planId": cancelled.ID}, 200)
	run(owner, cancelled.ID, true, 409)
	before := review("list")
	run(owner, before.ID, false, 400)
	run(other, before.ID, true, 409)
	if requests.Load() != 0 {
		t.Fatal("foreign, unconfirmed or preview request contacted provider")
	}
	cfg["accessToken"] = "fixture-rotated-credential-not-approved"
	put()
	run(owner, before.ID, true, 409)
	if requests.Load() != 0 {
		t.Fatal("changed private snapshot contacted provider")
	}
	cfg["accessToken"] = bearer
	put()
	before = review("list")
	if got := run(owner, before.ID, true, 200); !strings.Contains(string(got), "version_info") || requests.Load() != 2 {
		t.Fatal("missing tool-name projection", string(got), requests.Load())
	}
	run(owner, before.ID, true, 409)
	expect(owner, "/preview", map[string]any{"action": "call", "name": "unexpected_tool"}, 400)
	disabled, noTool, _ := deviceHTTPSFixture(t, false)
	if e := disabled.ConfigureExternalMCP(path, ""); e != nil {
		t.Fatal(e)
	}
	deviceReviewPasswordLogin(t, noTool, "fixture-owner")
	expect(noTool, "/preview", map[string]string{"action": "call"}, 409)
	before = review("call")
	if !strings.Contains(string(expect(owner, "/preview", map[string]string{"action": "call"}, 200)), "version_info") {
		t.Fatal("review omitted the selected tool")
	}
	before = review("call")
	if toolCalls.Load() != 0 || requests.Load() != 2 {
		t.Fatal("preview invoked external tool")
	}
	if got := run(owner, before.ID, true, 200); !strings.Contains(string(got), "controlled provider result") || toolCalls.Load() != 1 || requests.Load() != 5 {
		t.Fatal("confirmed fixed call", string(got), toolCalls.Load(), requests.Load())
	}
	run(owner, before.ID, true, 409)
	uncertainTool.Store(true)
	before = review("call")
	if body := run(owner, before.ID, true, 502); !strings.Contains(string(body), "mcp_external_call_unconfirmed") {
		t.Fatal("missing uncertainty", string(body))
	}
	run(owner, before.ID, true, 409)
	if toolCalls.Load() != 2 || requests.Load() != 8 {
		t.Fatal("uncertain call repeated", toolCalls.Load(), requests.Load())
	}
	before = review("revoke")
	if before.Target != p.URL+"/revoke" {
		t.Fatal("review did not disclose provider revocation destination")
	}
	uncertain := run(owner, before.ID, true, 502)
	if !strings.Contains(string(uncertain), "local_disconnected") || requests.Load() != 9 || revokes.Load() != 1 {
		t.Fatal("uncertain revoke result", string(uncertain), requests.Load(), revokes.Load())
	}
	run(owner, before.ID, true, 409)
	status := expect(owner, "", nil, 200)
	if !strings.Contains(string(status), "disconnected") || revokes.Load() != 1 {
		t.Fatal("not durably disconnected", string(status))
	}
	expect(owner, "/preview", map[string]string{"action": "list"}, 409)
}

func TestExternalMCPStandardHTTPListsWithNegotiatedSession(t *testing.T) {
	const poolToken = "owned-standard-session-bearer"
	const privateSID = "owned-MCP-session-3921"
	const cursor = "private-test-cursor/2+="
	var requests atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := requests.Add(1)
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+poolToken {
			t.Error("wrong pinned authority or credential")
			w.WriteHeader(403)
			return
		}
		sid, rev := r.Header.Get("Mcp-Session-Id"), r.Header.Get("Mcp-Protocol-Version")
		if i == 5 && r.Method == http.MethodDelete && sid == privateSID && rev == "2025-11-25" {
			w.WriteHeader(204)
			return
		}
		if r.Method != http.MethodPost || (i != 1 && (sid != privateSID || rev != "2025-11-25")) {
			t.Error("bad standard MCP transaction", i, r.Method, sid, rev)
			w.WriteHeader(400)
			return
		}
		var m struct {
			ID     json.RawMessage
			Method string
			Params map[string]json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&m) != nil {
			t.Error("invalid JSON-RPC")
			w.WriteHeader(400)
			return
		}
		switch {
		case i == 1 && m.Method == "initialize" && len(m.ID) > 0 && string(m.Params["protocolVersion"]) == `"2025-11-25"` && sid == "":
			w.Header().Set("Mcp-Session-Id", privateSID)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "id: prime-fixture\ndata:\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"},\"instructions\":\"never surface this\"}}\n\n", m.ID)
		case i == 2 && m.Method == "notifications/initialized" && m.ID == nil:
			w.WriteHeader(202)
		case i == 3 && m.Method == "tools/list" && m.ID != nil && m.Params["cursor"] == nil:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"document_lookup","description":"never surface this","inputSchema":{"type":"object"}}],"nextCursor":%q}}`, m.ID, cursor)
		case i == 4 && m.Method == "tools/list" && string(m.ID) == "3" && len(m.Params) == 1 && string(m.Params["cursor"]) == fmt.Sprintf("%q", cursor):
			w.Header().Set("Content-Type", "application/json")
			// A repeated cursor ends the bounded scan without replay, and the
			// management reply remains explicitly limited.
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"release_status","inputSchema":{"type":"object"}}],"nextCursor":%q}}`, m.ID, cursor)
		default:
			t.Error("unexpected transaction", i, m.Method)
			w.WriteHeader(400)
		}
	}))
	defer provider.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	profile := filepath.Join(dir, "standard.json")
	cfg, _ := json.Marshal(map[string]any{"version": 1, "state": "connected", "protocol": "2025-11-25", "endpoint": provider.URL + "/mcp", "accessToken": poolToken,
		"rootPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}))})
	if e := os.WriteFile(profile, cfg, 0600); e != nil {
		t.Fatal(e)
	}
	s, owner, _ := deviceHTTPSFixture(t, false)
	if e := s.ConfigureExternalMCP(profile, ""); e != nil {
		t.Fatal("standard profile not accepted:", e)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	if r := owner.call(t, mcpExternalPath, nil); r.status != 200 || requests.Load() != 0 {
		t.Fatal("status sent effects or did not read configuration")
	}
	p := owner.call(t, mcpExternalPath+"/preview", map[string]string{"action": "list"})
	var approval mcpExternalReview
	if p.status != 200 || json.Unmarshal(p.body, &approval) != nil || approval.ID == "" || requests.Load() != 0 {
		t.Fatal("preview did not stay local", p.status, string(p.body))
	}
	r := owner.call(t, mcpExternalPath+"/execute", map[string]any{"planId": approval.ID, "confirm": true})
	if r.status != 200 || !strings.Contains(string(r.body), `"names":["document_lookup","release_status"]`) || !strings.Contains(string(r.body), `"limited":true`) ||
		strings.Contains(string(r.body), "never surface") || strings.Contains(string(r.body), privateSID) || strings.Contains(string(r.body), poolToken) || strings.Contains(string(r.body), cursor) || requests.Load() != 5 {
		t.Fatal("unauthorized output or wrong standard transaction", r.status, string(r.body), requests.Load())
	}
	replay := owner.call(t, mcpExternalPath+"/execute", map[string]any{"planId": approval.ID, "confirm": true})
	if replay.status != 409 || requests.Load() != 5 {
		t.Fatal("replayed review reached provider", replay.status, requests.Load())
	}
}

func TestExternalMCPNamedPrivateRouteReviewCannotAuthorizeChangedPin(t *testing.T) {
	const key = "named-fixture-credential-no-wire"
	const endpoint = "https://mcp.site.test:443/mcp"
	const first = "192.168.12.36"
	const changed = "192.168.12.37"
	tlsFixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsFixture.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "provider.json")
	put := func(ip string, extra ...string) {
		t.Helper()
		pemRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.Certificate().Raw})
		data := map[string]any{"version": 1, "state": "connected", "endpoint": endpoint, "privateLan": true, "rootPEM": string(pemRoot),
			"protocol": "2025-11-25", "accessToken": key, "privateIP": ip,
			"revocationEndpoint": "https://mcp.site.test:443/oauth/revoke", "publicClientId": "fixture-client"}
		for _, field := range extra {
			if field == "refresh" {
				data["oauthRefresh"] = map[string]int{"version": 1}
			}
		}
		raw, _ := json.Marshal(data)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(first)
	s, owner, anonymous := deviceHTTPSFixture(t, false)
	if err := s.ConfigureExternalMCP(path, "version_info"); err != nil {
		t.Fatal(err)
	}
	if r := anonymous.call(t, mcpExternalPath, nil); r.status != 403 || strings.Contains(string(r.body), first) {
		t.Fatal("private route shown to anonymous actor")
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	check := func(suffix string, input any, status int) map[string]any {
		t.Helper()
		r := owner.call(t, mcpExternalPath+suffix, input)
		v := map[string]any{}
		if r.status != status || json.Unmarshal(r.body, &v) != nil || strings.Contains(string(r.body), key) || strings.Contains(string(r.body), path) {
			t.Fatalf("%s: status %d, want %d, body %q", suffix, r.status, status, r.body)
		}
		return v
	}
	if state := check("", nil, 200); state["privateIP"] != first || state["endpoint"] != endpoint {
		t.Fatal("missing first route", state)
	}
	r := check("/preview", map[string]string{"action": "list"}, 200)
	if r["privateIP"] != first || r["target"] != endpoint {
		t.Fatal("missing reviewed route", r)
	}
	put(changed)
	if out := check("/execute", map[string]any{"planId": r["id"], "confirm": true}, 409); out["code"] != "mcp_external_review_required" {
		t.Fatal("changed route must stop before any network", out)
	}
	if state := check("", nil, 200); state["privateIP"] != changed {
		t.Fatal("not the changed route", state)
	}
	put(changed, "refresh")
	check("", nil, 503)
	put(changed)
	r = check("/preview", map[string]string{"action": "disconnect"}, 200)
	put(first)
	if out := check("/execute", map[string]any{"planId": r["id"], "confirm": true}, 409); out["code"] != "mcp_external_review_required" {
		t.Fatal("stale local disconnect changed the new route", out)
	}
	if state := check("", nil, 200); state["state"] != "connected" || state["privateIP"] != first {
		t.Fatal("reconfigured local connection was not preserved", state)
	}
	check("/execute", map[string]any{"planId": r["id"], "confirm": true}, 409)
	r = check("/preview", map[string]string{"action": "disconnect"}, 200)
	check("/execute", map[string]any{"planId": r["id"], "confirm": true}, 200)
	if state := check("", nil, 200); len(state) != 1 || state["state"] != "disconnected" {
		t.Fatal("route leaked after local disconnect", state)
	}
}

func TestExternalMCPExpiredTokenAllowsCleanupButNotReadReview(t *testing.T) {
	const token = "fixture-expired-owned-token"
	var revoked, unexpected atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/revoke" || r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("token") != token {
			unexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		revoked.Add(1)
		w.WriteHeader(200)
	}))
	defer provider.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "provider.json")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	write := func(expires time.Time) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"version": 1, "state": "connected", "endpoint": provider.URL + "/mcp", "rootPEM": string(ca),
			"accessToken": token, "revocationEndpoint": provider.URL + "/revoke", "publicClientId": "fixture-client", "accessExpiresAt": expires.Unix()})
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(time.Now().Add(time.Hour))
	s, owner, _ := deviceHTTPSFixture(t, false)
	if e := s.ConfigureExternalMCP(path, "version_info"); e != nil {
		t.Fatal(e)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	expect := func(suffix string, input any, status int) map[string]any {
		t.Helper()
		r := owner.call(t, mcpExternalPath+suffix, input)
		var got map[string]any
		if r.status != status || json.Unmarshal(r.body, &got) != nil || strings.Contains(string(r.body), token) {
			t.Fatalf("unexpected status %d (expected %d) body %s", r.status, status, r.body)
		}
		return got
	}
	if state := expect("", nil, 200); state["accessExpired"] != nil {
		t.Fatal("live credential marked expired")
	}
	write(time.Now().Add(-time.Minute))
	state := expect("", nil, 200)
	if state["accessExpired"] != true || state["revocationEndpoint"] != provider.URL+"/revoke" {
		t.Fatal("expired credential lacks safe cleanup visibility", state)
	}
	for _, action := range []string{"list", "call"} {
		if got := expect("/preview", map[string]string{"action": action}, 409); got["code"] != "mcp_external_access_expired" {
			t.Fatal("wrong refusal", got)
		}
	}
	disconnect := expect("/preview", map[string]string{"action": "disconnect"}, 200)
	expect("/cancel", map[string]any{"planId": disconnect["id"]}, 200)
	revoke := expect("/preview", map[string]string{"action": "revoke"}, 200)
	if revoked.Load() != 0 || unexpected.Load() != 0 {
		t.Fatal("projection or rejected actions contacted provider")
	}
	if got := expect("/execute", map[string]any{"planId": revoke["id"], "confirm": true}, 200); got["state"] != "provider_request_accepted" {
		t.Fatal(got)
	}
	if got := expect("", nil, 200); len(got) != 1 || got["state"] != "disconnected" {
		t.Fatal(got)
	}
	if revoked.Load() != 1 || unexpected.Load() != 0 {
		t.Fatal("unexpected provider effects", revoked.Load(), unexpected.Load())
	}
}

func TestExternalMCPReviewedResourcesExposesNamesOnly(t *testing.T) {
	const token = "owner-resources-test-token"
	const sid = "owner-resources-test-session"
	const version = "2025-06-18"
	var hits atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := hits.Add(1)
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token ||
			(i > 1 && (r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != version)) {
			t.Error("wrong protocol or authority")
			w.WriteHeader(400)
			return
		}
		if i == 4 && r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		var m struct {
			Method string
			ID     json.RawMessage
			Params map[string]json.RawMessage
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&m) != nil {
			t.Error("invalid provider request")
			w.WriteHeader(400)
			return
		}
		switch {
		case i == 1 && m.Method == "initialize" && string(m.Params["protocolVersion"]) == `"2025-06-18"`:
			w.Header().Set("Mcp-Session-Id", sid)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"resources":{}},"serverInfo":{"name":"fixture","version":"1"}}}`, m.ID)
		case i == 2 && m.Method == "notifications/initialized":
			w.WriteHeader(202)
		case i == 3 && m.Method == "resources/list" && len(m.Params) == 0:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"name":"network_policy","uri":"fixture://private/docs","description":"discard-description"},{"name":%q,"uri":"fixture://private/1"},{"name":%q,"uri":"fixture://private/2"}],"nextCursor":"discard-cursor"}}`, m.ID, token, sid)
		default:
			t.Errorf("unexpected provider operation %d: %s", i, m.Method)
			w.WriteHeader(400)
		}
	}))
	defer peer.Close()
	dir := filepath.Join(t.TempDir(), "profile")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "provider.json")
	cfg := map[string]any{"version": 1, "state": "connected", "endpoint": peer.URL + "/mcp", "accessToken": token,
		"rootPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw}))}
	put := func() {
		data, _ := json.Marshal(cfg)
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put()
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	if e := s.ConfigureExternalMCP(path, ""); e != nil {
		t.Fatal(e)
	}
	preview := func(c *deviceHTTPSClient) deviceHTTPSReply {
		return c.call(t, mcpExternalPath+"/preview", map[string]string{"action": "resources"})
	}
	if res := preview(anon); res.status != 403 {
		t.Fatal("anonymous preview", res.status)
	}
	if res := preview(owner); res.status != 409 || hits.Load() != 0 {
		t.Fatalf("legacy profile unexpectedly offered resources: %d %s", res.status, res.body)
	}
	cfg["protocol"] = version
	put()
	state := owner.call(t, mcpExternalPath, nil)
	if state.status != 200 || !strings.Contains(string(state.body), `"resourceNames":true`) || hits.Load() != 0 {
		t.Fatal("standard profile capability projection", state.status, string(state.body), hits.Load())
	}
	p := preview(owner)
	var approval mcpExternalReview
	if p.status != 200 || json.Unmarshal(p.body, &approval) != nil || approval.Action != "resources" || approval.ID == "" || hits.Load() != 0 {
		t.Fatal("resource review not offline", p.status, string(p.body), hits.Load())
	}
	execute := func(confirm bool) deviceHTTPSReply {
		return owner.call(t, mcpExternalPath+"/execute", map[string]any{"planId": approval.ID, "confirm": confirm})
	}
	if res := execute(false); res.status != 400 || hits.Load() != 0 {
		t.Fatal("unconfirmed execution", res.status, hits.Load())
	}
	res := execute(true)
	var body struct {
		State   string
		Names   []string
		Limited bool
	}
	if res.status != 200 || json.Unmarshal(res.body, &body) != nil || body.State != "resources_listed" ||
		len(body.Names) != 1 || body.Names[0] != "network_policy" || !body.Limited || hits.Load() != 4 {
		t.Fatal("reviewed resource discovery", res.status, string(res.body), hits.Load())
	}
	for _, secret := range []string{token, sid, "fixture://", "discard-description", "discard-cursor", path} {
		if strings.Contains(string(res.body), secret) {
			t.Fatalf("metadata leaked: %s", res.body)
		}
	}
	if res := execute(true); res.status != 409 || hits.Load() != 4 {
		t.Fatal("resource review replay", res.status, hits.Load())
	}
}
