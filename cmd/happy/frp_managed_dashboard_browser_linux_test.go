//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
)

// Use the actual managed supervisors and owner HTTPS API with embedded assets;
// Each stock relay binds only owned loopback. One scenario keeps standalone
// relays for an injected upstream failure; the other configures primary via Happy.
func testManagedFRPDashboardOwnerBrowser(t *testing.T, frps, frpc string, digest func(string) string, relay, connector, visitor, passive server.FRPVisitorProfile, available *atomic.Bool, requests *atomic.Int64, managePrimary bool) {
	t.Helper()
	chromium, node, driver := os.Getenv("HAPPY_FRP_MANAGED_BROWSER"), os.Getenv("HAPPY_FRP_BROWSER_NODE"), os.Getenv("HAPPY_FRP_BROWSER_DRIVER")
	if node == "" || driver == "" {
		t.Fatal("provide owned Node and Playwright module paths for the browser witness")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	const password = "isolated generated fixture passphrase"
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned FRP app fixture","license":"CC0","entries":["synthetic blocked phrase only"]}`))
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	k, err := core.OpenLocalIdentity(statePath, policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := k.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "frp-ui-owner", DisplayName: "FRP fixture owner"}, password)
	if err == nil {
		_, err = k.Execute(plan.ID, true)
	}
	k.Close()
	if err != nil {
		t.Fatal(err)
	}

	g, err := core.Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	assets, err := fs.Sub(web.Assets, "dist")
	if err != nil {
		t.Fatal(err)
	}
	manager := httptest.NewUnstartedServer(nil)
	defer manager.Close()
	address := manager.Listener.Addr().String()
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + address
	s, err := server.NewWithOrigin(g, "", origin, assets)
	if err != nil {
		t.Fatal(err)
	}

	clients, err := openManagedFRPClients(ctx, root, frpc, digest(frpc), port)
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	a, b, err := openManagedFRPRelayPair(ctx, root, frps, digest(frps), port)
	if err != nil {
		t.Fatal(err)
	}
	defer a.worker.Close()
	defer b.worker.Close()
	s.ConfigureFRPRelay(a)
	s.ConfigureFRPRelaySecondary(b)
	s.ConfigureFRPConnector(clients.slot(2))
	s.ConfigureFRPConnectorSecondary(clients.slot(3))
	s.ConfigureFRPVisitor(clients.slot(0))
	s.ConfigureFRPVisitorSecondary(clients.slot(1))

	_, certPath, keyPath, _ := ownedDriveBrowserTLS(t, root)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	manager.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	manager.Config.Handler = s
	manager.StartTLS()

	secondaryRelay := relay
	secondaryRelay.RelayPort = passive.RelayPort
	if managePrimary {
		// This case proves isolation across independent relay scopes, not
		// two services sharing one relay, admission key or control port.
		secondaryRelay.Token = strings.Repeat("c", 64)
		secondaryRelay.VisitorSecret = strings.Repeat("d", 64)
		passive.Token, passive.VisitorSecret = secondaryRelay.Token, secondaryRelay.VisitorSecret
	}
	for i, profile := range []server.FRPVisitorProfile{relay, secondaryRelay} {
		if i == 0 && managePrimary {
			continue
		}
		dir := filepath.Join(root, "external-relay-"+strconv.Itoa(i))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range visitorMaterial(profile) {
			if name != "visitor-secret" {
				if err := os.WriteFile(filepath.Join(dir, name), value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			clear(value)
		}
		relayCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		worker := managedFRPVisitor{role: "relay", binary: frps, digest: digest(frps)}
		go func() {
			done <- runFRPPeerWithRelayGrant(relayCtx, worker.args(profile, dir), io.Discard, frps, profile.VisitorSecret)
		}()
		defer func() {
			stop()
			if err := <-done; err != nil {
				t.Error("owned standalone relay:", err)
			}
		}()
	}
	secondaryConnector := connector
	secondaryConnector.RelayPort = passive.RelayPort
	secondaryConnector.Token, secondaryConnector.VisitorSecret = secondaryRelay.Token, secondaryRelay.VisitorSecret

	apply := func(role server.FRPVisitorManager, action string, profile server.FRPVisitorProfile) {
		t.Helper()
		if _, e := role.Change(server.FRPVisitorCommand{Action: action, Confirm: true, Revision: role.View().Revision, Profile: profile}); e != nil {
			t.Fatalf("native fixture %s: %v", action, e)
		}
	}
	type configuredClient struct {
		manager server.FRPVisitorManager
		profile server.FRPVisitorProfile
	}
	rows := []configuredClient{
		{clients.slot(3), secondaryConnector}, {clients.slot(1), passive},
	}
	if !managePrimary {
		rows = append(rows, configuredClient{clients.slot(2), connector}, configuredClient{clients.slot(0), visitor})
	}
	for _, row := range rows {
		apply(row.manager, "save", row.profile)
		apply(row.manager, "start", server.FRPVisitorProfile{})
	}

	// Browser can move the synthetic upstream to unavailable, but only the
	// normal reviewed Happy controls can stop and restart visitor A.
	control := httptest.NewServer(newFRPOwnedFixtureControl(available))
	defer control.Close()
	options := map[string]any{"origin": origin, "fixture": control.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]), "browser": chromium, "driver": driver, "password": password}
	wantRelay := "unconfigured"
	if managePrimary {
		options["configure"] = map[string]server.FRPVisitorProfile{"relay": relay, "connector": connector, "visitor": visitor}
		options["passivePort"] = passive.VisitorPort
		wantRelay = "revoked"
	}
	input, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../scripts/test-frp-managed-dashboard-browser.mjs")
	if err != nil {
		t.Fatal(err)
	}
	process := exec.CommandContext(ctx, node, script)
	process.Stdin = bytes.NewReader(input)
	output, err := process.CombinedOutput()
	if err != nil {
		t.Fatalf("native dashboard browser fixture: %v\n%s", err, output)
	}
	t.Log(string(output))
	if requests.Load() == 0 || clients.slot(1).View().State != "running" || clients.slot(3).View().State != "running" || a.View().State != wantRelay || b.View().State != "unconfigured" ||
		!managePrimary && (clients.slot(0).View().State != "running" || clients.slot(2).View().State != "running") {
		t.Fatal("dashboard observations did not match actual supervisor state")
	}
	if managePrimary {
		a.worker.Close()
		b.worker.Close()
		reopenedA, reopenedB, reopenErr := openManagedFRPRelayPair(ctx, root, frps, digest(frps), port)
		if reopenErr != nil {
			t.Fatal(reopenErr)
		}
		defer reopenedA.worker.Close()
		defer reopenedB.worker.Close()
		reopened := reopenedA.View()
		if reopened.State != "revoked" || reopenedB.View().State != "unconfigured" {
			t.Fatal("relay retirement did not stay scoped after native reopen")
		}
		if _, saveErr := reopenedA.Change(server.FRPVisitorCommand{Action: "save", Confirm: true, Revision: reopened.Revision, Profile: relay}); saveErr == nil || saveErr.Error() != "frp_visitor_retired_key" {
			t.Fatalf("original relay credentials not denied after native reopen: %v", saveErr)
		}
	}
}

func newFRPOwnedFixtureControl(available *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/unavailable":
			available.Store(false)
		case "/available":
			available.Store(true)
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
