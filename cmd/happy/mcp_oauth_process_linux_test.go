//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNativeMCPOAuthActualCallbackAndDisconnectedRestart(t *testing.T) {
	const token = "owned-fixture-issued-oauth-access"
	const refresh = "owned-fixture-refresh-discarded"
	const replacementAccess = "owned-fixture-rotated-access"
	const replacementRefresh = "owned-fixture-refresh-rotation"
	const clientID = "happy-fixture-public"
	const scope = "tools:read"
	for _, mode := range []string{"valid", "issuer_missing", "issuer_mismatch", "profile_changed", "cancelled", "rotate", "refresh_uncertain", "refresh_nonrotating", "auto_rotate", "auto_uncertain"} {
		t.Run(mode, func(t *testing.T) {
			automatic := mode == "auto_rotate" || mode == "auto_uncertain"
			rotate := automatic || mode == "rotate" || mode == "refresh_uncertain" || mode == "refresh_nonrotating"
			var mu sync.Mutex
			var sequence []string
			denyTools := false
			activeAccess := token
			dir := filepath.Join(t.TempDir(), "private")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			cfg := filepath.Join(dir, "oauth.json")
			var issuer, verifierChallenge, redirect string
			provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				sequence = append(sequence, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server":
					if r.Method != "GET" || r.Header.Get("Authorization") != "" {
						t.Error("unsafe metadata fetch")
					}
					json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
						"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
						"token_endpoint_auth_methods_supported": []string{"none"}, "authorization_response_iss_parameter_supported": true,
						"grant_types_supported": []string{"authorization_code", "refresh_token"}})
				case "/authorize":
					v := r.URL.Query()
					if v.Get("resource") != issuer+"/mcp" || v.Get("client_id") != clientID || v.Get("scope") != scope ||
						v.Get("code_challenge_method") != "S256" || len(v.Get("state")) != 43 {
						t.Error("unbound authorization request")
					}
					verifierChallenge, redirect = v.Get("code_challenge"), v.Get("redirect_uri")
					callback := url.Values{"state": {v.Get("state")}, "code": {"owned-fixture-auth-code"}}
					switch mode {
					case "issuer_missing":
					case "issuer_mismatch":
						callback.Set("iss", issuer+"/")
					default:
						callback.Set("iss", issuer)
					}
					http.Redirect(w, r, redirect+"?"+callback.Encode(), 302)
				case "/token":
					if r.ParseForm() != nil {
						t.Error("invalid form")
						w.WriteHeader(400)
						return
					}
					if r.PostForm.Get("grant_type") == "refresh_token" {
						sequence[len(sequence)-1] = "/refresh"
						current, e := os.ReadFile(cfg)
						if !rotate || r.Method != "POST" || r.Header.Get("Authorization") != "" ||
							r.PostForm.Get("resource") != issuer+"/mcp" || r.PostForm.Get("client_id") != clientID ||
							r.PostForm.Get("scope") != scope || r.PostForm.Get("refresh_token") != refresh || len(r.PostForm) != 5 ||
							e != nil || !bytes.Contains(current, []byte("oauth_refresh_unconfirmed")) || bytes.Contains(current, []byte(token)) {
							t.Error("refresh request was not bound to approved durable disabled state")
							w.WriteHeader(400)
							return
						}
						if mode == "refresh_uncertain" || mode == "auto_uncertain" {
							w.WriteHeader(503)
							_, _ = io.WriteString(w, refresh)
							return
						}
						next := replacementRefresh
						if mode == "refresh_nonrotating" {
							next = refresh
						}
						activeAccess = replacementAccess
						json.NewEncoder(w).Encode(map[string]any{"access_token": replacementAccess, "token_type": "Bearer", "expires_in": 120, "scope": scope, "refresh_token": next})
						return
					}
					if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("grant_type") != "authorization_code" ||
						r.PostForm.Get("resource") != issuer+"/mcp" || r.PostForm.Get("redirect_uri") != redirect ||
						r.PostForm.Get("client_id") != clientID || r.PostForm.Get("code") != "owned-fixture-auth-code" {
						t.Error("unbound token exchange")
					}
					h := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
					if base64.RawURLEncoding.EncodeToString(h[:]) != verifierChallenge {
						t.Error("PKCE binding lost")
					}
					firstExpiry := 120
					if automatic {
						firstExpiry = 4
					}
					json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": firstExpiry, "scope": scope, "refresh_token": refresh})
				case "/mcp":
					if r.Header.Get("Authorization") != "Bearer "+activeAccess {
						t.Error("incorrect issued access token")
						w.WriteHeader(401)
						return
					}
					var req struct {
						ID     int
						Method string
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil {
						t.Error("bad MCP request")
						return
					}
					sequence[len(sequence)-1] = req.Method
					result := ""
					switch req.Method {
					case "server/discover":
						result = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
					case "tools/list":
						result = `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
					case "tools/call":
						if denyTools {
							w.WriteHeader(401)
							return
						}
						result = `{"resultType":"complete","content":[{"type":"text","text":"issued-token-call-confirmed"}]}`
					default:
						t.Error("unplanned tool method")
						return
					}
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
				default:
					t.Error("unapproved route", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			issuer = "https://" + provider.Listener.Addr().String()
			provider.StartTLS()
			defer provider.Close()
			trace := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(sequence) }
			root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
			profile := map[string]any{"version": 1, "state": "oauth_pending", "endpoint": issuer + "/mcp", "issuer": issuer,
				"rootPEM": string(root), "publicClientId": clientID, "scope": scope}
			if rotate {
				in := filepath.Join(t.TempDir(), "keys")
				if e := os.Mkdir(in, 0700); e != nil {
					t.Fatal(e)
				}
				keyPath := filepath.Join(in, "master.json")
				key := sha256.Sum256([]byte("owned synthetic fixture key"))
				raw, _ := json.Marshal(map[string]any{"version": 1, "key": base64.RawStdEncoding.EncodeToString(key[:])})
				if e := os.WriteFile(keyPath, raw, 0600); e != nil {
					t.Fatal(e)
				}
				profile["refreshKeyFile"] = keyPath
			}
			if automatic {
				profile["autoRefresh"] = true
			}
			pending, _ := json.Marshal(profile)
			if e := os.WriteFile(cfg, pending, 0600); e != nil {
				t.Fatal(e)
			}
			approval := regexp.MustCompile(`Type ((?:LOGIN|CALL|DISCONNECT|REFRESH) [0-9a-f]{16}) to authorize`)
			authURL := regexp.MustCompile(`(?m)^Authorization URL: (https://[^\r\n]+)\r?$`)
			ptyRun := func(args []string, login bool, reply bool) (string, error) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
				defer cancel()
				args = append([]string{"mcp-catalog"}, args...)
				cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
				cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
				if bin := os.Getenv("HAPPY_MCP_OAUTH_WITNESS_BINARY"); bin != "" {
					cmd = exec.CommandContext(ctx, bin, args...)
				}
				m, s := acmePTY(t)
				defer m.Close()
				cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
				cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
				initial := trace()
				if e := cmd.Start(); e != nil {
					t.Fatal(e)
				}
				s.Close()
				var captured bytes.Buffer
				answered, visited := false, false
				for ctx.Err() == nil {
					wait := []unix.PollFd{{Fd: int32(m.Fd()), Events: unix.POLLIN}}
					n, e := unix.Poll(wait, 100)
					if e != nil && !errors.Is(e, unix.EINTR) {
						t.Fatal(e)
					}
					if n == 0 {
						continue
					}
					var block [2048]byte
					n, e = m.Read(block[:])
					if n > 0 {
						captured.Write(block[:n])
					}
					if e != nil {
						if !errors.Is(e, unix.EIO) && e != io.EOF {
							t.Fatal(e)
						}
						break
					}
					if match := approval.FindSubmatch(captured.Bytes()); !answered && len(match) == 2 {
						if !slices.Equal(initial, trace()) {
							t.Fatal("network before owner confirmation")
						}
						line := string(match[1])
						if !reply {
							line = "NO"
						}
						if _, e = fmt.Fprintln(m, line); e != nil {
							t.Fatal(e)
						}
						answered = true
					}
					if match := authURL.FindSubmatch(captured.Bytes()); login && !visited && len(match) == 2 {
						if !reply || !answered {
							t.Fatal("authorization URL before confirmed approval")
						}
						if mode == "profile_changed" {
							if e = os.WriteFile(cfg, append(bytes.Clone(pending), ' '), 0600); e != nil {
								t.Fatal(e)
							}
						}
						response, e := provider.Client().Get(string(match[1]))
						if e != nil {
							t.Fatal("test user agent did not obtain a callback", e)
						}
						response.Body.Close()
						if mode == "issuer_missing" || mode == "issuer_mismatch" {
							if response.StatusCode != 400 {
								t.Fatal("invalid issuer callback did not fail", response.StatusCode)
							}
						} else if response.StatusCode != 200 {
							t.Fatal("expected callback receipt", response.StatusCode)
						}
						visited = true
					}
				}
				e := cmd.Wait()
				snapshot := captured.String()
				if strings.Contains(snapshot, token) || strings.Contains(snapshot, refresh) || strings.Contains(snapshot, replacementRefresh) || strings.Contains(snapshot, replacementAccess) || strings.Contains(snapshot, "owned-fixture-auth-code") {
					t.Fatal("credential or code appeared in terminal output")
				}
				return snapshot, e
			}
			out, e := ptyRun([]string{"--connect-protected-oauth", "--private-connection", cfg}, true, mode != "cancelled")
			if mode != "valid" && !rotate {
				want := []string{"/.well-known/oauth-authorization-server", "/authorize"}
				if mode == "cancelled" {
					want = nil
				}
				if e == nil || !slices.Equal(trace(), want) {
					t.Fatalf("bad authorization contacted unexpected routes: %v %v %s", e, trace(), out)
				}
				b, err := os.ReadFile(cfg)
				if err != nil || bytes.Contains(b, []byte(token)) || !bytes.Equal(bytes.TrimSpace(b), pending) {
					t.Fatal("bad flow stored a credential", err)
				}
				return
			}
			if e != nil || !strings.Contains(out, "OAuth connection saved") ||
				!slices.Equal(trace(), []string{"/.well-known/oauth-authorization-server", "/authorize", "/token"}) {
				t.Fatalf("valid authorization not saved: %v %v %s", e, trace(), out)
			}
			body, e := os.ReadFile(cfg)
			modeInfo, modeErr := os.Lstat(cfg)
			if e != nil || modeErr != nil || modeInfo.Mode().Perm() != 0600 || !bytes.Contains(body, []byte(token)) ||
				bytes.Contains(body, []byte(refresh)) || !bytes.Contains(body, []byte("\"accessExpiresAt\"")) {
				t.Fatal("wrong saved access record")
			}
			call := []string{"--call-reviewed-protected-tool", "version_info", "--private-connection", cfg}
			if automatic {
				var expiration struct {
					At int64 `json:"accessExpiresAt"`
				}
				if json.Unmarshal(body, &expiration) != nil || expiration.At <= 0 {
					t.Fatal("missing accessible deadline")
				}
				time.Sleep(max(time.Until(time.Unix(expiration.At, 0).Add(50*time.Millisecond)), 0))
				before := trace()
				if out, e = ptyRun(call, false, false); e == nil || !slices.Equal(before, trace()) {
					t.Fatal("unapproved call attempted auto refresh", e, out)
				}
				out, e = ptyRun(call, false, true)
				if mode == "auto_uncertain" {
					if e == nil || !strings.Contains(out, "mcp_oauth_refresh_unconfirmed") ||
						!slices.Equal(trace(), append(slices.Clone(before), "/refresh")) {
						t.Fatal("failed preflight advanced to tool or repeated", e, out, trace())
					}
					before = trace()
					if out, e = ptyRun(call, false, true); e == nil || !slices.Equal(trace(), before) {
						t.Fatal("uncertain state resumed", e, out)
					}
					return
				}
				want := append(slices.Clone(before), "/refresh", "server/discover", "tools/list", "tools/call")
				if e != nil || !strings.Contains(out, "issued-token-call-confirmed") || !slices.Equal(trace(), want) {
					t.Fatal("expired token did not refresh exactly once before the confirmed tool", e, out, trace())
				}
				mu.Lock()
				denyTools = true
				mu.Unlock()
				before = trace()
				if out, e = ptyRun(call, false, true); e == nil ||
					!slices.Equal(trace(), append(slices.Clone(before), "server/discover", "tools/list", "tools/call")) {
					t.Fatal("provider denial after tool dispatch retried or refreshed", e, out, trace())
				}
				if out, e = ptyRun([]string{"--disconnect-protected", "--private-connection", cfg}, false, true); e != nil {
					t.Fatal("disconnect after auto refresh failed", e, out)
				}
				before = trace()
				for _, args := range [][]string{call, {"--refresh-protected-oauth", "--private-connection", cfg}} {
					if out, e = ptyRun(args, false, true); e == nil || !strings.Contains(out, "mcp_protected_disconnected") ||
						!slices.Equal(trace(), before) {
						t.Fatal("disconnected native process auto-refreshed or called", e, out)
					}
				}
				return
			}
			if out, e = ptyRun(call, false, true); e != nil || !strings.Contains(out, "issued-token-call-confirmed") {
				t.Fatalf("authorized user could not use the newly issued credential: %v %q", e, out)
			}
			if !slices.Equal(trace(), []string{"/.well-known/oauth-authorization-server", "/authorize", "/token", "server/discover", "tools/list", "tools/call"}) {
				t.Fatal("unexpected native call after login", trace())
			}
			refreshCmd := []string{"--refresh-protected-oauth", "--private-connection", cfg}
			if rotate {
				if !bytes.Contains(body, []byte("oauthRefresh")) {
					t.Fatal("refresh opt-in did not store a sealed credential")
				}
				savedBefore := trace()
				if out, e = ptyRun(refreshCmd, false, false); e == nil || !slices.Equal(savedBefore, trace()) || !strings.Contains(out, "REFRESH ") {
					t.Fatalf("unapproved refresh sent network: %v %q", e, out)
				}
				out, e = ptyRun(refreshCmd, false, true)
				if !slices.Equal(append(slices.Clone(savedBefore), "/refresh"), trace()) {
					t.Fatal("refresh not a single bound request", trace())
				}
				after, readErr := os.ReadFile(cfg)
				if readErr != nil || bytes.Contains(after, []byte(replacementRefresh)) || bytes.Contains(after, []byte(refresh)) {
					t.Fatal("refresh secret or error exposed on disk", readErr)
				}
				if mode != "rotate" {
					if e == nil || !strings.Contains(out, "mcp_oauth_refresh_unconfirmed") || !bytes.Contains(after, []byte("oauth_refresh_unconfirmed")) {
						t.Fatalf("unconfirmed refresh did not stay locally disabled: %v %q", e, out)
					}
					beforeAfter := trace()
					for _, attempt := range [][]string{call, refreshCmd} {
						if out, e = ptyRun(attempt, false, true); e == nil || !slices.Equal(beforeAfter, trace()) || !strings.Contains(out, "mcp_oauth_refresh_unconfirmed") {
							t.Fatalf("uncertain state retried or called: %v %q", e, out)
						}
					}
					return
				}
				if e != nil || !strings.Contains(out, "OAuth access refreshed") || !bytes.Contains(after, []byte(replacementAccess)) ||
					bytes.Contains(after, []byte(token)) || !bytes.Contains(after, []byte("oauthRefresh")) {
					t.Fatalf("rotated credential not saved: %v %q", e, out)
				}
				if out, e = ptyRun(call, false, true); e != nil || !strings.Contains(out, "issued-token-call-confirmed") {
					t.Fatalf("new process could not use rotated credential: %v %q", e, out)
				}
			}
			if out, e = ptyRun([]string{"--disconnect-protected", "--private-connection", cfg}, false, true); e != nil || !strings.Contains(out, "locally disconnected") {
				t.Fatal("could not disconnect the new OAuth credential", e, out)
			}
			before := trace()
			if out, e = ptyRun(call, false, true); e == nil || !strings.Contains(out, "mcp_protected_disconnected") || !slices.Equal(before, trace()) {
				t.Fatal("new process contacted provider after disconnect", e, out)
			}
			if rotate {
				if out, e = ptyRun(refreshCmd, false, true); e == nil || !strings.Contains(out, "mcp_protected_disconnected") || !slices.Equal(before, trace()) {
					t.Fatal("new process attempted refresh after disconnect", e, out)
				}
			}
		})
	}
}
