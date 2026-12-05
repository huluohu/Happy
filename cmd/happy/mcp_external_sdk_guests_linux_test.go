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
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Optional independently implemented SDK witness. The fixed peer IP belongs
// only to the two-guest isolated QEMU fixture, never the developer's LAN.
func TestNativeMCPIndependentSDKProtectedReadAndRevoke(t *testing.T) {
	binary := os.Getenv("HAPPY_EXTERNAL_MCP_WITNESS_BINARY")
	peerRoots := os.Getenv("HAPPY_MCP_OWNED_PEER_CA")
	proof, _ := os.ReadFile("/app/happy-owned-isolated-mcp")
	if binary == "" || peerRoots == "" || string(proof) != "two-owned-guests-no-external-route\n" {
		t.Skip("explicit two-guest isolated fixture required")
	}
	const endpoint = "https://mcp.sdk.test:18571/mcp"
	const peerIP = "192.168.54.2"
	const protocol = "2025-11-25"
	const ownerName = "mcp-sdk-owner"
	const password = "synthetic owner sdk isolated witness"
	const route = "/api/mcp/external"
	privateCA, err := os.ReadFile(peerRoots)
	if err != nil || len(privateCA) > 8192 {
		t.Fatal("owned peer CA unavailable", err)
	}
	for _, mode := range []struct{ name, token string }{
		{"provider", "owned-sdk-peer-provider-invalidated-A"},
		{"local", "owned-sdk-peer-local-disconnect-B"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			data, private := filepath.Join(base, "data"), filepath.Join(base, "profile")
			for _, p := range []string{data, private} {
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			profile := filepath.Join(private, "connection.json")
			raw, err := json.Marshal(map[string]any{
				"version": 1, "state": "connected", "protocol": protocol, "endpoint": endpoint,
				"privateLan": true, "privateIP": peerIP, "rootPEM": string(privateCA), "accessToken": mode.token,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(profile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			ca := reloadCA(t, 1)
			tlsMaterial, _ := ca.material(t, 2, time.Now().Add(time.Hour))
			tlsPath := filepath.Join(data, "management.json")
			if err = os.WriteFile(tlsPath, tlsMaterial, 0600); err != nil {
				t.Fatal(err)
			}
			policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned independent SDK witness","license":"CC0","entries":["blocked synthetic fixture phrase"]}`))
			if err != nil {
				t.Fatal(err)
			}
			db, err := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := db.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: ownerName, DisplayName: "Synthetic SDK Owner"}, password)
			if err == nil {
				_, err = db.Execute(plan.ID, true)
			}
			db.Close()
			if err != nil {
				t.Fatal(err)
			}

			for _, restart := range []bool{false, true} {
				func() {
					bind, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					addr := bind.Addr().String()
					_, port, _ := net.SplitHostPort(addr)
					bind.Close()
					origin := "https://localhost:" + port
					ctx, stop := context.WithTimeout(t.Context(), 110*time.Second)
					defer stop()
					cmd := exec.CommandContext(ctx, binary, "--data="+data, "--listen="+addr, "--management-origin="+origin,
						"--management-tls-input="+tlsPath, "--mcp-external-input="+profile, "--mcp-external-approved-tool=version_info")
					nativeLog, err := os.Create(filepath.Join(t.TempDir(), "native.log"))
					if err != nil {
						t.Fatal(err)
					}
					defer nativeLog.Close()
					cmd.Stdout, cmd.Stderr = nativeLog, nativeLog
					if err = cmd.Start(); err != nil {
						t.Fatal(err)
					}
					done := make(chan error, 1)
					go func() { done <- cmd.Wait() }()
					defer func() {
						_ = cmd.Process.Signal(os.Interrupt)
						select {
						case <-done:
						case <-time.After(2 * time.Second):
							stop()
							<-done
						}
						logged, _ := os.ReadFile(nativeLog.Name())
						if bytes.Contains(logged, []byte(mode.token)) || bytes.Contains(logged, []byte(password)) {
							t.Error("credential reached native logs")
						}
						if t.Failed() {
							t.Log(string(logged))
						}
					}()
					pool := x509.NewCertPool()
					pool.AddCert(ca.cert)
					httpTransport := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, dest string) (net.Conn, error) {
						if dest != "localhost:"+port {
							return nil, fmt.Errorf("outside owned management origin")
						}
						return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
					}}
					defer httpTransport.CloseIdleConnections()
					jar, _ := cookiejar.New(nil)
					client := &http.Client{Transport: httpTransport, Jar: jar, Timeout: 5 * time.Second}
					ready := false
					for end := time.Now().Add(8 * time.Second); time.Now().Before(end); {
						res, e := client.Get(origin + "/api/auth/mode")
						if e == nil {
							res.Body.Close()
							if res.StatusCode == 200 {
								ready = true
								break
							}
						}
						time.Sleep(40 * time.Millisecond)
					}
					if !ready {
						t.Fatal("actual management process did not become ready")
					}
					stamps := struct{ SessionStamp, OwnerStamp string }{}
					request := func(path string, payload any, want int) []byte {
						t.Helper()
						verb, reader := "GET", io.Reader(nil)
						if payload != nil {
							verb = "POST"
							raw, e := json.Marshal(payload)
							if e != nil {
								t.Fatal(e)
							}
							reader = bytes.NewReader(raw)
						}
						req, e := http.NewRequestWithContext(ctx, verb, origin+path, reader)
						if e != nil {
							t.Fatal(e)
						}
						req.Header.Set("Origin", origin)
						if payload != nil {
							req.Header.Set("Content-Type", "application/json")
						}
						if stamps.SessionStamp != "" {
							req.Header.Set("X-Happy-Session", stamps.SessionStamp)
							req.Header.Set("X-Happy-Owner", stamps.OwnerStamp)
						}
						res, e := client.Do(req)
						if e != nil {
							t.Fatal(path, e)
						}
						defer res.Body.Close()
						got, e := io.ReadAll(io.LimitReader(res.Body, 8192))
						if e != nil {
							t.Fatal(e)
						}
						if bytes.Contains(got, []byte(mode.token)) || bytes.Contains(got, []byte("owned-provider-credential-body")) || bytes.Contains(got, []byte(profile)) {
							t.Fatal("private provider data escaped the console")
						}
						if want != res.StatusCode {
							t.Fatalf("%s: status %d want %d: %s", path, res.StatusCode, want, got)
						}
						return got
					}
					request("/api/login", map[string]string{"username": ownerName, "password": password}, 200)
					if json.Unmarshal(request("/api/state", nil, 200), &stamps) != nil || stamps.SessionStamp == "" || stamps.OwnerStamp == "" {
						t.Fatal("owner context unavailable")
					}
					if restart {
						if got := request(route, nil, 200); !bytes.Contains(got, []byte(`"state":"disconnected"`)) {
							t.Fatal("local disconnect lost on restart")
						}
						for _, action := range []string{"call", "list", "resources"} {
							request(route+"/preview", map[string]string{"action": action}, 409)
						}
						return
					}
					review := func(action string) string {
						t.Helper()
						got := request(route+"/preview", map[string]string{"action": action}, 200)
						var p struct{ ID, PrivateIP string }
						if json.Unmarshal(got, &p) != nil || p.ID == "" || p.PrivateIP != peerIP {
							t.Fatal("owner review not bound to owned peer", string(got))
						}
						return p.ID
					}
					run := func(id string, want int) []byte {
						return request(route+"/execute", map[string]any{"planId": id, "confirm": true}, want)
					}
					if mode.name == "provider" {
						if got := run(review("list"), 200); !bytes.Contains(got, []byte(`"names":["version_info"]`)) {
							t.Fatal("independent SDK listing was not projected", string(got))
						}
					}
					first := review("call")
					if got := run(first, 200); !bytes.Contains(got, []byte("independent SDK verified version")) {
						t.Fatal("independent SDK call did not return supported text", string(got))
					}
					run(first, 409)
					if mode.name == "provider" {
						if browser := os.Getenv("HAPPY_MCP_OWNED_BROWSER_WITNESS"); browser != "" {
							cert := filepath.Join(base, "browser-public-ca.pem")
							if e := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0600); e != nil {
								t.Fatal(e)
							}
							browserCtx, stopBrowser := context.WithTimeout(ctx, 75*time.Second)
							cmd := exec.CommandContext(browserCtx, "/usr/bin/python3", browser, origin, cert)
							cmd.Stdin = bytes.NewReader([]byte(password))
							out, e := cmd.CombinedOutput()
							stopBrowser()
							if bytes.Contains(out, []byte(password)) || bytes.Contains(out, []byte(mode.token)) {
								t.Fatal("browser witness exposed fixture credentials")
							}
							if e != nil || !bytes.Contains(out, []byte("MCP_BROWSER_PROTECTED_REJECTION_WITNESSED")) {
								t.Fatal("real operator browser did not witness safe provider refusal", e, string(out))
							}
							t.Log(string(out))
						} else {
							second := review("call")
							if got := run(second, 409); !bytes.Contains(got, []byte("mcp_external_provider_credentials_rejected")) {
								t.Fatal("provider 401 appears as different outcome", string(got))
							}
							run(second, 409)
						}
					}
					if got := run(review("disconnect"), 200); !bytes.Contains(got, []byte(`"state":"disconnected"`)) {
						t.Fatal("local disconnection failed", string(got))
					}
					for _, action := range []string{"call", "list"} {
						request(route+"/preview", map[string]string{"action": action}, 409)
					}
				}()
			}
			t.Log("owned independent SDK:", mode.name, "approval/call, offline disconnect and restarted console denial passed")
		})
	}
}
