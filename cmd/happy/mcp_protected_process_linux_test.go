//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNativeProtectedMCPCallAndDurableDisconnect(t *testing.T) {
	const token = "synthetic-protected-mcp-credential"
	const sid = "synthetic-private-resource-session"
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "connection.json")
	var mx sync.Mutex
	var methods []string
	var revoked, revokeUnavailable atomic.Bool
	var resourceMode atomic.Int32
	var fixtureProtocol atomic.Value
	fixtureProtocol.Store("2025-11-25")
	var revocations atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/revoke" {
			revocations.Add(1)
			saved, e := os.ReadFile(path)
			if r.TLS == nil || r.Method != "POST" || r.URL.RawQuery != "" ||
				r.Header.Get("Authorization") != "" || r.ParseForm() != nil ||
				r.PostForm.Get("token") != token || r.PostForm.Get("token_type_hint") != "access_token" ||
				r.PostForm.Get("client_id") != "owned-public-client" || len(r.PostForm) != 3 ||
				e != nil || bytes.Contains(saved, []byte(token)) || !bytes.Contains(saved, []byte("disconnected")) {
				t.Error("revocation was unbound, or local disconnect was not durable first")
				w.WriteHeader(400)
				return
			}
			if revokeUnavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, token) // Never emit raw upstream error body.
				return
			}
			revoked.Store(true)
			w.WriteHeader(200)
			return
		}
		if revoked.Load() && r.URL.Path == "/mcp" && r.Header.Get("Authorization") == "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/mcp" && r.TLS != nil &&
			r.Header.Get("Authorization") == "Bearer "+token && r.Header.Get("Mcp-Session-Id") == sid &&
			r.Header.Get("Mcp-Protocol-Version") == fixtureProtocol.Load().(string) {
			mx.Lock()
			methods = append(methods, "delete")
			mx.Unlock()
			w.WriteHeader(204)
			return
		}
		var input struct {
			ID     int
			Method string
			Params map[string]json.RawMessage
		}
		if r.TLS == nil || r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token ||
			json.NewDecoder(r.Body).Decode(&input) != nil {
			t.Error("unsafe or unrecognized provider request")
			w.WriteHeader(400)
			return
		}
		mx.Lock()
		methods = append(methods, input.Method)
		mx.Unlock()
		payload := ""
		switch input.Method {
		case "server/discover":
			payload = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
		case "tools/list":
			payload = fmt.Sprintf(`{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}},{"name":%q,"inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`, token)
		case "tools/call":
			payload = `{"resultType":"complete","content":[{"type":"text","text":"approved-owned-response"}]}`
		case "initialize":
			w.Header().Set("Mcp-Session-Id", sid)
			payload = fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"resources":{}},"serverInfo":{"name":"Owned fixture","version":"1"}}`, fixtureProtocol.Load().(string))
		case "notifications/initialized", "resources/list", "resources/read":
			if r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != fixtureProtocol.Load().(string) {
				t.Error("resource metadata request lost the exact session")
				w.WriteHeader(400)
				return
			}
			if input.Method == "notifications/initialized" {
				w.WriteHeader(202)
				return
			}
			if input.Method == "resources/read" {
				if resourceMode.Load() != 5 || input.ID != 3 || len(input.Params) != 1 || string(input.Params["uri"]) != `"fixture://owned/text"` {
					t.Error("read not bound to exact owner-reviewed resource")
					w.WriteHeader(400)
					return
				}
				payload = `{"contents":[{"uri":"fixture://owned/text","mimeType":"text/plain","text":"read-back: 甲\u001b[31m"}]}`
				break
			}
			if resourceMode.Load() == 5 {
				payload = `{"resources":[{"name":"项目指南","uri":"fixture://owned/text","mimeType":"text/plain"}]}`
				break
			}
			if len(input.Params) != 0 {
				mode := resourceMode.Load()
				expected := "CURSOR-NOT-DISPLAYED"
				if mode == 2 && input.ID >= 4 {
					expected = fmt.Sprintf("PAGE-%d-NOT-DISPLAYED", input.ID-1)
				}
				want, _ := json.Marshal(expected)
				if len(input.Params) != 1 || !bytes.Equal(input.Params["cursor"], want) {
					t.Error("continuation cursor changed or exceeded its method")
					w.WriteHeader(400)
					return
				}
				payload = `{"resources":[{"name":"项目目录","uri":"fixture:duplicate"},{"name":"第二页条目","uri":"fixture:SECOND-URI-NOT-DISPLAYED"}]}`
				if mode == 1 {
					payload = strings.TrimSuffix(payload, "}") + `,"nextCursor":"CURSOR-NOT-DISPLAYED"}`
				} else if mode == 2 {
					payload = fmt.Sprintf(`{"resources":[{"name":"分页条目%d","uri":"fixture:RESOURCE-URI-NOT-DISPLAYED"}],"nextCursor":"PAGE-%d-NOT-DISPLAYED"}`, input.ID-1, input.ID)
				}
				break
			}
			payload = fmt.Sprintf(`{"resources":[{"name":"项目目录","uri":"file:///URI-NOT-DISPLAYED","description":"DESCRIPTION-NOT-DISPLAYED"},{"name":%q,"uri":"fixture:item"},{"name":%q,"uri":"fixture:second"}],"nextCursor":"CURSOR-NOT-DISPLAYED"}`, token, sid)
			if resourceMode.Load() == 3 {
				// Replace the owner file after receiving the first fixed page
				// request, before the client can dispatch the continuation.
				current, e := os.ReadFile(path)
				if e != nil || os.WriteFile(path, append(current, ' '), 0600) != nil {
					t.Error("could not replace fixture custody")
				}
			}
			if resourceMode.Load() == 4 {
				payload = `{"resources":[],"nextCursor":"` + sid + `"}`
			}
		default:
			t.Error("unexpected provider method")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, input.ID, payload)
	}))
	defer provider.Close()
	count := func() int {
		mx.Lock()
		defer mx.Unlock()
		return len(methods)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	raw, _ := json.Marshal(map[string]any{"version": 1, "state": "connected", "endpoint": provider.URL + "/mcp", "rootPEM": string(rootPEM), "accessToken": token})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	call := []string{"--call-reviewed-protected-tool", "version_info", "--private-connection", path}
	disconnect := []string{"--disconnect-protected", "--private-connection", path}
	prompt := regexp.MustCompile(`Type ((?:CALL|DISCONNECT|REVOKE|LIST|RESOURCES|DISCOVER|READ) [0-9a-f]{16}) to authorize`)
	var process func([]string, bool, string, func()) (string, error)
	process = func(args []string, tty bool, answer string, beforeAnswer func()) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		supplied := append([]string{"mcp-catalog"}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, supplied...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		if binary := os.Getenv("HAPPY_PROTECTED_MCP_WITNESS_BINARY"); binary != "" {
			cmd = exec.CommandContext(ctx, binary, supplied...)
		}
		if !tty {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			b, e := cmd.CombinedOutput()
			if bytes.Contains(b, []byte(token)) {
				t.Fatal("private bearer printed")
			}
			return string(b), e
		}
		m, s := acmePTY(t)
		defer m.Close()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		s.Close()
		var b bytes.Buffer
		baseline, answered := count(), 0
		for ctx.Err() == nil {
			change := []unix.PollFd{{Fd: int32(m.Fd()), Events: unix.POLLIN}}
			n, e := unix.Poll(change, 100)
			if e != nil && !errors.Is(e, unix.EINTR) {
				t.Fatal(e)
			}
			if n == 0 {
				continue
			}
			var block [2048]byte
			n, e = m.Read(block[:])
			if n > 0 {
				b.Write(block[:n])
			}
			if e != nil {
				if !errors.Is(e, unix.EIO) && e != io.EOF {
					t.Fatal(e)
				}
				break
			}
			if matches := prompt.FindAllSubmatch(b.Bytes(), -1); len(matches) > answered {
				match := matches[answered]
				if answered == 0 && count() != baseline {
					t.Fatal("network before owner approval")
				}
				if answered == 1 && count() != baseline+4 {
					t.Fatal("read phase sent network before second approval")
				}
				if beforeAnswer != nil && (answer != "change-second" && answer != "disconnect-second" || answered == 1) {
					beforeAnswer()
				}
				reply := string(match[1])
				if answer == "reject" || (answered == 1 && answer == "reject-second") {
					reply = "NO"
				}
				if _, e = fmt.Fprintln(m, reply); e != nil {
					t.Fatal(e)
				}
				answered++
			}
		}
		e := cmd.Wait()
		if bytes.Contains(b.Bytes(), []byte(token)) {
			t.Fatal("private bearer printed")
		}
		return b.String(), e
	}
	if out, err := process(call, false, "", nil); err == nil || count() != 0 || !strings.Contains(out, "requires_controlling_terminal") {
		t.Fatalf("noninteractive dispatch: %v %q", err, out)
	}
	if out, err := process(call, true, "reject", nil); err == nil || count() != 0 || !strings.Contains(out, "CALL ") {
		t.Fatalf("cancelled dispatch: %v %q", err, out)
	}
	if out, err := process(call, true, "confirm", func() {
		if err := os.WriteFile(path, append(bytes.Clone(raw), ' '), 0600); err != nil {
			t.Fatal(err)
		}
	}); err == nil || count() != 0 || !strings.Contains(out, "mcp_protected_changed") {
		t.Fatalf("changed file dispatch: %v %q", err, out)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := process(call, true, "confirm", nil); err != nil || count() != 3 || !strings.Contains(out, "approved-owned-response") {
		t.Fatalf("protected tool not confirmed: %v %q", err, out)
	}
	if out, err := process(disconnect, true, "confirm", nil); err != nil || count() != 3 || !strings.Contains(out, "locally disconnected") {
		t.Fatalf("offline disconnect: %v %q", err, out)
	}
	if saved, err := os.ReadFile(path); err != nil || bytes.Contains(saved, []byte(token)) || !bytes.Contains(saved, []byte("disconnected")) {
		t.Fatal("disconnect did not durably remove credential", err)
	}
	if out, err := process(call, true, "confirm", nil); err == nil || count() != 3 || !strings.Contains(out, "mcp_protected_disconnected") {
		t.Fatalf("disconnected token reused by new native process: %v %q", err, out)
	}

	withRevoke := map[string]any{"version": 1, "state": "connected", "endpoint": provider.URL + "/mcp",
		"rootPEM": string(rootPEM), "accessToken": token, "revocationEndpoint": provider.URL + "/oauth/revoke",
		"publicClientId": "owned-public-client"}
	rewritten, _ := json.Marshal(withRevoke)
	if err := os.WriteFile(path, rewritten, 0600); err != nil {
		t.Fatal(err)
	}
	revoke := []string{"--revoke-protected", "--private-connection", path}
	if out, err := process(revoke, true, "reject", nil); err == nil || revocations.Load() != 0 || !strings.Contains(out, "REVOKE ") {
		t.Fatalf("declined provider request: %v %q", err, out)
	}
	if out, err := process(call, true, "confirm", nil); err != nil || count() != 6 || !strings.Contains(out, "approved-owned-response") {
		t.Fatalf("provider did not accept before revocation: %v %q", err, out)
	}
	if out, err := process(revoke, true, "confirm", nil); err != nil || revocations.Load() != 1 || !strings.Contains(out, "Provider acknowledged") {
		t.Fatalf("provider revocation not confirmed: %v %q", err, out)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", provider.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":6,"method":"server/discover"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := provider.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("independent resource still accepts the old token", resp.StatusCode)
	}
	if out, err := process(call, true, "confirm", nil); err == nil || count() != 6 ||
		!strings.Contains(out, "mcp_protected_disconnected") || revocations.Load() != 1 {
		t.Fatalf("post-revoke Happy sent another request: %v %q", err, out)
	}
	// A separate owned negative case uses a re-provisioned fixture token and
	// an unavailable revocation handler. Local disconnect still stands.
	revoked.Store(false)
	revokeUnavailable.Store(true)
	if err := os.WriteFile(path, rewritten, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := process(revoke, true, "confirm", nil); err == nil || revocations.Load() != 2 ||
		!strings.Contains(out, "mcp_provider_revocation_unconfirmed_local_disconnect_committed") {
		t.Fatalf("provider failure was treated as success or retried: %v %q", err, out)
	}
	if out, err := process(call, true, "confirm", nil); err == nil || count() != 6 || revocations.Load() != 2 ||
		!strings.Contains(out, "mcp_protected_disconnected") {
		t.Fatalf("unconfirmed provider response reopened local connection: %v %q", err, out)
	}

	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	list := []string{"--list-protected-tools", "--private-connection", path}
	before := count()
	if out, err := process(list, true, "reject", nil); err == nil || count() != before || !strings.Contains(out, "LIST ") {
		t.Fatalf("declined catalog list sent network: %v %q", err, out)
	}
	if out, err := process(list, true, "confirm", nil); err != nil || count() != before+2 ||
		!strings.Contains(out, "No tool was called") || !strings.Contains(out, "version_info") {
		t.Fatalf("approved metadata listing failed: %v %q", err, out)
	}
	mx.Lock()
	if methods[before] != "server/discover" || methods[before+1] != "tools/list" {
		t.Fatal("metadata listing invoked something besides discovery and names")
	}
	mx.Unlock()
	var standard map[string]any
	if err := json.Unmarshal(raw, &standard); err != nil {
		t.Fatal(err)
	}
	standard["protocol"] = "2025-11-25"
	standardBytes, _ := json.Marshal(standard)
	if err := os.WriteFile(path, standardBytes, 0600); err != nil {
		t.Fatal(err)
	}
	resources := []string{"--list-protected-resources", "--private-connection", path}
	before = count()
	if out, err := process(resources, true, "reject", nil); err == nil || count() != before || !strings.Contains(out, "RESOURCES ") {
		t.Fatalf("declined resource discovery sent network: %v %q", err, out)
	}
	out, err := process(resources, true, "confirm", nil)
	if err != nil || !strings.Contains(out, "项目目录") || !strings.Contains(out, "one bounded page") ||
		strings.Contains(out, sid) || strings.Contains(out, "-NOT-DISPLAYED") {
		t.Fatalf("unsafe or unavailable bounded resource discovery: %v %q", err, out)
	}
	mx.Lock()
	sequence := strings.Join(methods[before:], ",")
	mx.Unlock()
	if sequence != "initialize,notifications/initialized,resources/list,delete" {
		t.Fatal("unexpected request on the approved metadata connection")
	}

	pages := []string{"--list-protected-resource-pages", "--private-connection", path}
	approveSnapshot := bytes.Clone(standardBytes)
	for _, mode := range []int32{0, 1, 2, 3, 4} {
		resourceMode.Store(mode)
		if err := os.WriteFile(path, approveSnapshot, 0600); err != nil {
			t.Fatal(err)
		}
		before = count()
		if out, err := process(pages, true, "reject", nil); err == nil || count() != before || !strings.Contains(out, "up to four") {
			t.Fatalf("pagination dispatched before approval or scope was not presented: %v %q", err, out)
		}
		out, err := process(pages, true, "confirm", nil)
		if strings.Contains(out, sid) || strings.Contains(out, "-NOT-DISPLAYED") {
			t.Fatalf("resource pagination disclosed transport or provider details: %q", out)
		}
		want := "initialize,notifications/initialized,resources/list,resources/list,delete"
		switch mode {
		case 0, 1:
			if err != nil || !strings.Contains(out, "第二页条目") || strings.Count(out, "项目目录") != 1 ||
				!strings.Contains(out, "Some names may be omitted") {
				t.Fatalf("unsafe duplicate or repeated-cursor handling: %v %q", err, out)
			}
		case 2:
			want = "initialize,notifications/initialized,resources/list,resources/list,resources/list,resources/list,delete"
			if err != nil || !strings.Contains(out, "分页条目4") || !strings.Contains(out, "Some names may be omitted") {
				t.Fatalf("four-page cap not confirmed: %v %q", err, out)
			}
		case 3, 4:
			want = "initialize,notifications/initialized,resources/list,delete"
			if err == nil || strings.Contains(out, "Reported resource names") {
				t.Fatalf("continuation accepted changed custody or unsafe cursor: %v %q", err, out)
			}
		}
		mx.Lock()
		sequence = strings.Join(methods[before:], ",")
		mx.Unlock()
		if sequence != want {
			t.Fatalf("unexpected pagination methods: %q", sequence)
		}
	}

	resourceMode.Store(5)
	read := []string{"--read-protected-resource", "项目指南", "--private-connection", path}
	for _, version := range []string{"2025-06-18", "2025-11-25"} {
		fixtureProtocol.Store(version)
		standard["protocol"] = version
		exact, _ := json.Marshal(standard)
		for _, decision := range []string{"no-tty", "reject", "reject-second", "change-second", "disconnect-second", "confirm"} {
			if err := os.WriteFile(path, exact, 0600); err != nil {
				t.Fatal(err)
			}
			before = count()
			var beforeAnswer func()
			if decision == "change-second" {
				beforeAnswer = func() {
					if err := os.WriteFile(path, append(bytes.Clone(exact), ' '), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if decision == "disconnect-second" {
				beforeAnswer = func() {
					if out, e := process(disconnect, true, "confirm", nil); e != nil || !strings.Contains(out, "locally disconnected") {
						t.Fatalf("could not disconnect while reviewing: %v %q", e, out)
					}
				}
			}
			out, err := process(read, decision != "no-tty", decision, beforeAnswer)
			mx.Lock()
			observed := strings.Join(methods[before:], ",")
			mx.Unlock()
			const discovery = "initialize,notifications/initialized,resources/list,delete"
			want := discovery
			if decision == "reject" || decision == "no-tty" {
				want = ""
			}
			if decision == "confirm" {
				want += ",initialize,notifications/initialized,resources/list,resources/read,delete"
			}
			if observed != want || (err == nil) != (decision == "confirm") {
				t.Fatalf("%s %s: got %q err=%v output=%q", version, decision, observed, err, out)
			}
			if decision != "reject" && decision != "no-tty" && !strings.Contains(out, "fixture://owned/text") {
				t.Fatal("second approval did not identify exact resource")
			}
			if strings.Contains(out, "read-back:") != (decision == "confirm") || strings.Contains(out, `\x1b[31m`) != (decision == "confirm") || strings.Contains(out, "\x1b[31m") || strings.Contains(out, sid) {
				t.Fatalf("unsafe or unavailable display: %q", out)
			}
		}
	}
}
