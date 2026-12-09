//go:build linux

package acmeissuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pairedWebsiteFixtureProc struct {
	logName string
	stop    func()
}

func startPairedWebsiteFixture(t *testing.T, ctx context.Context, bin, dir string, args ...string) pairedWebsiteFixtureProc {
	t.Helper()
	log, e := os.CreateTemp(dir, "website-*.log")
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, log, log
	if e = cmd.Start(); e != nil {
		log.Close()
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil && ctx.Err() == nil {
				t.Errorf("native website process exited: %v", err)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Error("native website process did not exit")
		}
		_ = log.Close()
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Log(string(raw))
		}
	}
	t.Cleanup(stop)
	return pairedWebsiteFixtureProc{logName: log.Name(), stop: stop}
}

func pairedWebsiteListen(t *testing.T) (string, string) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := l.Addr().String()
	_ = l.Close()
	_, port, _ := net.SplitHostPort(bind)
	return bind, port
}

func pairedWebsiteKeyPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func pairedWebsiteCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func pairedWebsiteFixtureClient(t *testing.T, bind string, roots *x509.CertPool, names ...string) *http.Client {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if !slices.Contains(names, address) {
				return nil, errors.New("unexpected website fixture destination")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: time.Second}
}

func pairedWebsiteObserve(client *http.Client, url, expectedBody string) string {
	r, e := client.Get(url)
	if e != nil {
		return ""
	}
	defer r.Body.Close()
	body, e := io.ReadAll(io.LimitReader(r.Body, 4096))
	if e != nil || r.StatusCode != http.StatusOK || r.Header.Get("Set-Cookie") != "" || r.TLS == nil ||
		len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || expectedBody != "" && string(body) != expectedBody {
		return ""
	}
	leaf := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	return hex.EncodeToString(leaf[:])
}

func TestOwnedDNS01PairedWebsiteNativeProcess(t *testing.T) {
	bin := os.Getenv("HAPPY_DNS01_WITNESS_BIN")
	if bin == "" {
		t.Skip("exact native Happy paired website witness not requested")
	}
	for _, mode := range []string{"rotated", "lost-order", "one-denied", "profile-replaced"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			verifyOwnedDNS01WebsitePair(t, bin, mode, "")
		})
	}
}

func TestOwnedDNS01PairedSharedFrontendNativeProcess(t *testing.T) {
	bin, seed := os.Getenv("HAPPY_DNS01_WITNESS_BIN"), os.Getenv("HAPPY_PAIRED_FRONTEND_SEED_BIN")
	if bin == "" || seed == "" {
		t.Skip("exact native Happy and shared frontend test seeder required")
	}
	for _, mode := range []string{"rotated", "lost-order", "one-denied", "profile-replaced", "paused-restart", "mapped-rolling", "mapped-refused", "mapped-lost-order", "handoff-live", "handoff-reply-lost", "handoff-interrupted", "handoff-expired", "handoff-wrong-peer", "handoff-series-live", "handoff-series-missed", "handoff-series-paused", "handoff-series-revoked", "handoff-managed-receiver", "handoff-managed-ui", "handoff-managed-replace", "handoff-managed-container-receiver"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			verifyOwnedDNS01WebsitePair(t, bin, mode, seed)
		})
	}
}

func verifyOwnedDNS01WebsitePair(t *testing.T, bin, mode, seed string) {
	t.Helper()
	mapped := strings.HasPrefix(mode, "mapped-")
	autoHandoff := strings.HasPrefix(mode, "handoff-")
	replacePair := mode == "handoff-managed-replace"
	managedUI := mode == "handoff-managed-ui" || replacePair
	containerReceiver := mode == "handoff-managed-container-receiver"
	managed := mode == "handoff-managed-receiver" || managedUI || containerReceiver
	series := strings.HasPrefix(mode, "handoff-series-") || managed
	ctx, cancel := context.WithTimeout(t.Context(), 125*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	wait := func(budget time.Duration, ready func() bool) {
		t.Helper()
		for until := time.Now().Add(budget); ctx.Err() == nil && time.Now().Before(until); time.Sleep(30 * time.Millisecond) {
			if ready() {
				return
			}
		}
		t.Fatal("expected native website behavior not observed")
	}
	d := newWireDNSFixture(t, "owned.test")
	f := fixture(t, NewBroker())
	f.mu.Lock()
	f.dns01, f.dnsPair, f.distinctOrders, f.firstLifetime = d, true, true, 117*time.Second
	if mode == "mapped-rolling" || mode == "mapped-refused" {
		f.secondLifetime = 105 * time.Second
	} else if series {
		// Exercise the actual receiver's ten-second native reload cadence
		// with time to observe B, restart, and see the separate C window.
		f.secondLifetime = 135 * time.Second
		if replacePair {
			f.secondLifetime = 157 * time.Second
		}
	}
	if mode == "lost-order" || mode == "mapped-lost-order" {
		f.failOrderAt = 2
	} else if mode == "one-denied" {
		f.dnsPairMode, f.dnsPairModeAt = "base-authorization-fails", 2
	}
	f.mu.Unlock()

	bind, port := pairedWebsiteListen(t)
	hosts := []string{"owned.test:" + port, "edge.owned.test:" + port}
	roots := []string{"https://" + hosts[0], "https://" + hosts[1]}
	content := []string{"owned apex upstream bytes", "owned child upstream bytes"}
	shared := seed != ""
	if shared {
		hosts = append(hosts, "other.test:"+port)
		roots = append(roots, "https://"+hosts[2])
		content = append(content, "independent same-listener upstream bytes")
	}
	var count [3]atomic.Int64
	upstreams := make([]string, len(hosts))
	for i := range hosts {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count[i].Add(1)
			if r.URL.Path != "/proof" || !shared && (r.Host != hosts[i] || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
				r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-For") != "") {
				t.Error("proxy misrouted authority, path or credential")
				http.Error(w, "unexpected request", 400)
				return
			}
			if !shared {
				w.Header().Set("Set-Cookie", "site-token=synthetic")
			}
			_, _ = io.WriteString(w, content[i])
		}))
		t.Cleanup(up.Close)
		upstreams[i] = up.Listener.Addr().String()
	}

	// Separate actual Happy instance, unrelated leaf and listener. It
	// remains healthy and unchanged across the paired edge renewal.
	unrelatedBind, unrelatedPort := pairedWebsiteListen(t)
	unrelatedHost := "other.test:" + unrelatedPort
	unrelatedOrigin := "https://" + unrelatedHost
	uKey := key(t)
	uTpl := &x509.Certificate{SerialNumber: big.NewInt(200), DNSNames: []string{"other.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	uLeaf, err := x509.CreateCertificate(rand.Reader, uTpl, f.root, uKey.Public(), f.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedTLS := filepath.Join(dir, "unrelated-tls.json")
	ownedDNS01WitnessJSON(t, unrelatedTLS, map[string]string{"certificatePEM": pairedWebsiteCertPEM(uLeaf) + pairedWebsiteCertPEM(f.root.Raw), "privateKeyPEM": pairedWebsiteKeyPEM(t, uKey)})

	uSum := sha256.Sum256(uLeaf)
	uSHA := hex.EncodeToString(uSum[:])
	var unrelated func() bool
	if !shared {
		other := startPairedWebsiteFixture(t, ctx, bin, dir, "--data="+filepath.Join(dir, "other-data"), "--listen="+unrelatedBind,
			"--management-origin="+unrelatedOrigin, "--management-tls-input="+unrelatedTLS)
		defer other.stop()
		uClient := pairedWebsiteFixtureClient(t, unrelatedBind, f.issuerRoots, unrelatedHost)
		unrelated = func() bool { return pairedWebsiteObserve(uClient, unrelatedOrigin+"/health/ready", "") == uSHA }
		wait(7*time.Second, unrelated)
	} else {
		uClient := pairedWebsiteFixtureClient(t, bind, f.issuerRoots, hosts[2])
		unrelated = func() bool { return pairedWebsiteObserve(uClient, roots[2]+"/proof", content[2]) == uSHA }
	}

	profile := filepath.Join(dir, "profile.json")
	leafPEM := pairedWebsiteKeyPEM(t, key(t))
	ownedDNS01WitnessJSON(t, profile, map[string]any{"version": 2, "name": d.name, "alias": d.profile.Alias,
		"zone": d.profile.Zone, "address": d.profile.Address, "tsigName": d.profile.TSIGName, "tsigSecret": d.profile.TSIGSecret,
		"directory": f.url("directory"), "caAddress": strings.TrimPrefix(f.server.URL, "https://"),
		"transportRootPEM": pairedWebsiteCertPEM(f.server.Certificate().Raw), "issuerRootPEM": pairedWebsiteCertPEM(f.root.Raw),
		"accountKeyPEM": pairedWebsiteKeyPEM(t, key(t)), "leafKeyPEM": leafPEM})
	out, err := exec.CommandContext(ctx, bin, "acme-dns-issue", "--profile", profile, "--apply").CombinedOutput()
	var receipt struct{ Certificate, Fingerprint, ProfileSHA256, AccountURL string }
	if err != nil || json.Unmarshal(out, &receipt) != nil || receipt.Fingerprint == "" || receipt.AccountURL != f.url("account/1") {
		t.Fatalf("initial paired native issuance failed: %v %s", err, out)
	}
	chain, err := os.ReadFile(filepath.Join(dir, receipt.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	active, renewal, site := filepath.Join(dir, "site-tls.json"), filepath.Join(dir, "renew.json"), filepath.Join(dir, "sites.json")
	mapDir := ""
	planVersion := 1
	if series {
		planVersion = 2
	}
	if mapped {
		mapDir = t.TempDir()
		if err := os.Chmod(mapDir, 0700); err != nil {
			t.Fatal(err)
		}
		if mode != "mapped-lost-order" {
			planVersion = 2
		}
	}
	old := ownedDNS01WitnessJSON(t, active, map[string]string{"certificatePEM": string(chain), "privateKeyPEM": leafPEM})
	ownedDNS01WitnessJSON(t, renewal, map[string]any{"version": planVersion, "profile": "profile.json", "profileSHA256": receipt.ProfileSHA256,
		"currentFingerprint": receipt.Fingerprint, "accountURL": receipt.AccountURL})
	var handoff *renewalTransferFixture
	if managed {
		handoff = setupManagedRenewalTransferFixture(t, ctx, bin, f, receipt.Fingerprint, old, managedUI, containerReceiver)
	} else if autoHandoff {
		handoff = setupRenewalTransferFixture(t, ctx, bin, mode, f, receipt.Fingerprint, old)
	}
	var siteRaw []byte
	var startArgs []string
	if shared {
		data := filepath.Join(dir, "gateway")
		if e := os.Mkdir(data, 0700); e != nil {
			t.Fatal(e)
		}
		seedPath := filepath.Join(dir, "test-seed.json")
		ownedDNS01WitnessJSON(t, seedPath, map[string]any{
			"state": filepath.Join(data, "state.json"), "listen": bind, "targets": upstreams, "chains": []string{string(chain), pairedWebsiteCertPEM(uLeaf) + pairedWebsiteCertPEM(f.root.Raw)},
			"keys": []string{leafPEM, pairedWebsiteKeyPEM(t, uKey)},
		})
		seedCmd := exec.CommandContext(ctx, seed, "-test.run=^TestNativePairedFrontendSeed$", "-test.v")
		seedCmd.Env = append(os.Environ(), "HAPPY_PAIRED_FRONTEND_TEST_SEED="+seedPath)
		if out, e := seedCmd.CombinedOutput(); e != nil {
			t.Fatalf("cannot seed persisted frontend: %v %s", e, out)
		}
		apexSite := map[string]string{"host": "owned.test", "leafSHA256": receipt.Fingerprint, "tlsInput": active, "dns01RenewalPolicy": renewal}
		if mapped {
			apexSite["mappingDirectory"] = mapDir
		}
		if handoff != nil && handoff.profile != "" {
			apexSite["handoffProfile"] = handoff.profile
		}
		siteRaw = ownedDNS01WitnessJSON(t, site, map[string]any{"version": 2, "listen": bind, "sites": []map[string]string{
			{"host": "edge.owned.test", "leafSHA256": receipt.Fingerprint, "sharesTLSWith": "owned.test"},
			{"host": "other.test", "leafSHA256": uSHA, "tlsInput": unrelatedTLS},
			apexSite,
		}})
		startArgs = []string{"--data=" + data, "--listen=" + unrelatedBind, "--frontend-acme-profile=" + site}
	} else {
		siteRaw = ownedDNS01WitnessJSON(t, site, map[string]any{"version": 2, "listen": bind, "origin": roots[0], "upstream": upstreams[0],
			"childOrigin": roots[1], "childUpstream": upstreams[1], "tlsInput": active, "renewalPolicy": renewal})
		startArgs = []string{"site-acme", "--profile", site}
	}
	c := pairedWebsiteFixtureClient(t, bind, f.issuerRoots, append(slices.Clone(hosts), "unconfigured.owned.test:"+port)...)
	probe := func() [2]string {
		return [2]string{pairedWebsiteObserve(c, roots[0]+"/proof", content[0]), pairedWebsiteObserve(c, roots[1]+"/proof", content[1])}
	}
	oldPair := [2]string{receipt.Fingerprint, receipt.Fingerprint}
	edge := startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
	defer func() { edge.stop() }()
	wait(7*time.Second, func() bool { return probe() == oldPair })
	for _, i := range []int{0, 1} {
		req, _ := http.NewRequest("GET", roots[i]+"/proof", nil)
		req.Host = hosts[1-i]
		r, err := c.Do(req)
		if err != nil || r.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("crossed SNI and authority were not rejected: %v", err)
		}
		_ = r.Body.Close()
		if shared {
			req.Host = hosts[2]
			r, err = c.Do(req)
			if err != nil || r.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("crossed SNI to independent same-listener route: %v", err)
			}
			_ = r.Body.Close()
			continue
		}
		r, err = c.Get(roots[i] + "/api/session")
		if err != nil || r.StatusCode != http.StatusNotFound {
			t.Fatalf("website edge allowed management route: %v", err)
		}
		_ = r.Body.Close()
		req, _ = http.NewRequest("GET", roots[i]+"/proof", nil)
		req.Header.Set("Authorization", "Bearer synthetic-inbound-only")
		req.Header.Set("Cookie", "synthetic-site-token=private")
		req.Header.Set("X-Forwarded-Host", "other.test")
		r, err = c.Do(req)
		if err != nil || r.StatusCode != http.StatusOK || r.Header.Get("Set-Cookie") != "" {
			t.Fatalf("website request was not isolated: %v", err)
		}
		_ = r.Body.Close()
	}
	assertClosedWildcard := func() {
		t.Helper()
		if r, e := c.Get("https://unconfigured.owned.test:" + port + "/proof"); e == nil {
			r.Body.Close()
			t.Fatal("wildcard opened an unconfigured website")
		}
	}
	assertClosedWildcard()
	if count[0].Load() == 0 || count[1].Load() == 0 || !unrelated() || shared && count[2].Load() == 0 {
		t.Fatal("one of the routes or unrelated process was not running")
	}
	counts := func() (int, int) { f.mu.Lock(); defer f.mu.Unlock(); return f.orders, f.posts }
	stopped := func() bool {
		raw, _ := os.ReadFile(edge.logName)
		return bytes.Contains(raw, []byte("no automatic retry"))
	}
	var checkedOwner *http.Client
	if shared {
		manager := "http://" + unrelatedBind
		if mode == "paused-restart" {
			chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN")
			if chrome != "" {
				script, err := filepath.Abs("../../web/tests/paired-renewal-browser.mjs")
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(ctx, "node", script, chrome, manager, dir)
				if out, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("real browser did not complete approval and revocation: %v %s", e, out)
				} else {
					t.Log(strings.TrimSpace(string(out)))
				}
			} else {
				client := pairOwnerHTTP(t, manager)
				status := pairOwnerRead(t, client, manager)
				if status.Enabled || status.Phase != "paused" || status.Revision != 0 {
					t.Fatal("first boot was not paused", status)
				}
				enabled := pairOwnerChange(t, client, manager, status, "enable", 200)
				if !enabled.Enabled || enabled.Phase != "scheduled" || enabled.Revision != 1 {
					t.Fatal("grant failed", enabled)
				}
				pairOwnerChange(t, client, manager, status, "pause", 409)
				paused := pairOwnerChange(t, client, manager, enabled, "pause", 200)
				if paused.Enabled || paused.Phase != "paused" || paused.Revision != 2 {
					t.Fatal("revocation failed", paused)
				}
			}
			edge.stop()
			edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
			wait(6*time.Second, func() bool { return probe() == oldPair && unrelated() })
			after := pairOwnerRead(t, pairOwnerHTTP(t, manager), manager)
			if after.Enabled || after.Phase != "paused" || after.Revision != 2 || after.ActiveLeafSHA256 != receipt.Fingerprint {
				t.Fatal("restart did not retain revocation and current certificate", after)
			}
			// Observe across the real renewal clock window, not just an immediate restart.
			end := time.Now().Add(20 * time.Second)
			for time.Now().Before(end) {
				orders, _ := counts()
				if orders != 1 || probe() != oldPair || !unrelated() {
					t.Fatal("paused renewal mutated a route, leaf, or order", orders)
				}
				time.Sleep(200 * time.Millisecond)
			}
			a, del, vals := d.readback()
			if a != 2 || del != 2 || !slices.Equal(vals, []string{"seed-unrelated"}) {
				t.Fatal("pause allowed new DNS updates", a, del, vals)
			}
			t.Log("persistent owner revocation: no additional ACME order or DNS mutation across restart and due window; all three route bytes and leaves unchanged")
			return
		}
		if handoff != nil && handoff.register != nil {
			handoff.register(manager, filepath.Join(dir, "gateway"))
		}
		client := pairOwnerHTTP(t, manager)
		checkedOwner = client
		status := pairOwnerRead(t, client, manager)
		if status.Enabled || status.Phase != "paused" || status.ActiveLeafSHA256 != receipt.Fingerprint {
			t.Fatal("frontend was not waiting for authorization", status)
		}
		var enabled pairOwnerStatus
		if mapped {
			if status.MappingDirectory != mapDir || status.MappingPhase != "paused" {
				t.Fatal("enrolled mapping did not wait for approval", status)
			}
			if _, err := os.Stat(filepath.Join(mapDir, "current.json")); !os.IsNotExist(err) {
				t.Fatalf("mapping wrote before consent: %v", err)
			}
			withoutConsent := status
			withoutConsent.MappingDirectory = ""
			pairOwnerChange(t, client, manager, withoutConsent, "enable", 400)
			chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN")
			if (mode == "mapped-rolling" || mode == "mapped-refused") && chrome != "" {
				script, err := filepath.Abs("../../web/tests/paired-renewal-browser.mjs")
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(ctx, "node", script, chrome, manager, dir, mapDir)
				if out, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("browser failed to authorize exact mapping: %v %s", e, out)
				} else {
					t.Log(strings.TrimSpace(string(out)))
				}
				enabled = pairOwnerRead(t, client, manager)
			} else {
				enabled = pairOwnerChange(t, client, manager, status, "enable", 200)
			}
		} else if handoff != nil {
			if status.Handoff == nil || (status.Handoff.Renewals == 2) != series || status.Handoff.Label != "接收端 A" || status.Handoff.Service != "owned.test" || status.Handoff.Phase != "paused" {
				t.Fatal("remote receipt did not identify the approved receiving service", status.Handoff)
			}
			withoutConsent := status
			withoutConsent.Handoff = nil
			pairOwnerChange(t, client, manager, withoutConsent, "enable", 400)
			stalePeer := status
			stalePeer.Binding = strings.Repeat("0", 64)
			pairOwnerChange(t, client, manager, stalePeer, "enable", 409)
			if chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN"); chrome != "" && (mode == "handoff-live" || mode == "handoff-interrupted" || series) {
				confirm := "confirm"
				if series {
					confirm = "confirm-series"
				}
				checkHandoffInChromium(t, ctx, chrome, manager, dir, confirm)
				enabled = pairOwnerRead(t, client, manager)
			} else {
				enabled = pairOwnerChange(t, client, manager, status, "enable", 200)
			}
		} else {
			enabled = pairOwnerChange(t, client, manager, status, "enable", 200)
		}
		if !enabled.Enabled {
			t.Fatal("authorized renewal not armed", enabled)
		}
		pairOwnerChange(t, client, manager, status, "pause", 409)
	}
	if handoff != nil {
		manager := "http://" + unrelatedBind
		owner := checkedOwner
		if owner == nil {
			owner = pairOwnerHTTP(t, manager)
		}
		var renewed [2]string
		wait(35*time.Second, func() bool {
			renewed = probe()
			return renewed[0] != "" && renewed[0] == renewed[1] && renewed != oldPair && unrelated()
		})
		if series {
			b := renewed
			missed, paused, remoteRevoked := mode == "handoff-series-missed", mode == "handoff-series-paused", mode == "handoff-series-revoked"
			remoteB := b[0]
			if missed {
				select {
				case <-handoff.interrupted:
				case <-time.After(6 * time.Second):
					t.Fatal("did not miss the first handoff")
				}
				remoteB = receipt.Fingerprint
			}
			wait(14*time.Second, func() bool { return handoff.probe() == remoteB })
			if paused {
				current := pairOwnerRead(t, owner, manager)
				revoked := pairOwnerChange(t, owner, manager, current, "pause", 200)
				if revoked.Enabled || revoked.Handoff == nil || revoked.Handoff.Phase != "paused" {
					t.Fatal("second dispatch was not revoked", revoked)
				}
			}
			if remoteRevoked {
				current := pairOwnerRead(t, owner, manager)
				unconfirmed := current
				unconfirmed.Binding = strings.Repeat("0", 64)
				pairOwnerChange(t, owner, manager, unconfirmed, "revoke-handoff", 409)
				if chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN"); chrome != "" {
					checkHandoffInChromium(t, ctx, chrome, manager, dir, "revoke")
				} else {
					pairOwnerChange(t, owner, manager, current, "revoke-handoff", 200)
				}
				revoked := pairOwnerRead(t, owner, manager)
				if !revoked.Enabled || revoked.Handoff == nil || revoked.Handoff.Phase != "revoked" || revoked.Revision != current.Revision+1 {
					t.Fatal("remote revocation did not preserve local renewal", revoked)
				}
			}
			if replacePair {
				current := pairOwnerRead(t, owner, manager)
				if !current.Enabled || current.Handoff == nil || current.ActiveLeafSHA256 != b[0] {
					t.Fatal("replacement attempted without the active first renewal", current)
				}
				revoked := pairOwnerChange(t, owner, manager, current, "revoke-handoff", 200)
				if !revoked.Enabled || revoked.Handoff.Phase != "revoked" {
					t.Fatal("remote revocation interrupted local renewal", revoked)
				}
				paused := pairOwnerChange(t, owner, manager, revoked, "pause", 200)
				if paused.Enabled || paused.Handoff.Phase != "revoked" {
					t.Fatal("old pair could still dispatch before replacement", paused)
				}
				// The owner must be able to resume replacement after a process
				// restart, before the two endpoints exchange new authority.
				edge.stop()
				edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
				wait(8*time.Second, func() bool { return probe() == b })
				owner = pairOwnerHTTP(t, manager)
				restartStatus := pairOwnerRead(t, owner, manager)
				if restartStatus.Enabled || restartStatus.Revision != paused.Revision || restartStatus.Handoff == nil || restartStatus.Handoff.Phase != "revoked" {
					t.Fatal("revoked authority returned after restart", restartStatus)
				}
				handoff.replace(manager, filepath.Join(dir, "gateway"), b[0], owner)
				ready := pairOwnerRead(t, owner, manager)
				if ready.Enabled || ready.Binding == paused.Binding || ready.Handoff == nil || ready.Handoff.Phase != "paused" || ready.Handoff.Renewals != 0 {
					t.Fatal("replacement reused old or silently authorized new authority", ready)
				}
				pairOwnerChange(t, owner, manager, paused, "enable", 409)
			}
			// Restart both services with B local. A missed first dispatch
			// cannot be replayed or silently made the receiver's predecessor.
			edge.stop()
			handoff.restart(remoteB)
			edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
			wait(8*time.Second, func() bool { return probe() == b })
			owner = pairOwnerHTTP(t, manager)
			if replacePair {
				ready := pairOwnerRead(t, owner, manager)
				if ready.ActiveLeafSHA256 != b[0] || ready.Handoff == nil || ready.Handoff.Phase != "paused" || ready.Enabled {
					t.Fatal("replacement did not survive reboot in a paused state", ready)
				}
				pairOwnerChange(t, owner, manager, ready, "enable", 200)
			}
			if paused {
				time.Sleep(33 * time.Second)
				status := pairOwnerRead(t, owner, manager)
				orders, _ := counts()
				if orders != 2 || probe() != b || handoff.probe() != remoteB || status.Enabled || status.Handoff.Phase != "paused" {
					t.Fatal("revoked rolling plan mutated a live peer or issued another order", orders, status)
				}
			} else {
				var c [2]string
				phase, remoteC := "live", ""
				if missed {
					phase, remoteC = "predecessor-unconfirmed", remoteB
				} else if remoteRevoked {
					phase, remoteC = "revoked", remoteB
				}
				wait(66*time.Second, func() bool {
					c = probe()
					if c[0] == "" || c[0] != c[1] || c == b || !unrelated() {
						return false
					}
					if !missed && !remoteRevoked {
						remoteC = c[0]
					}
					status := pairOwnerRead(t, owner, manager)
					return status.Phase == "completed" && status.Handoff != nil && status.Handoff.Phase == phase && handoff.probe() == remoteC
				})
				if n, _ := counts(); n != 3 {
					t.Fatal("expected baseline and exactly two local renewals", n)
				}
				if missed {
					for _, path := range []string{handoff.receipt, filepath.Join(filepath.Dir(handoff.receipt), "certificate-handoff-second.json"), filepath.Join(filepath.Dir(handoff.intent), "certificate-handoff-second.json")} {
						if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("missed predecessor must block receiver staging and a second dispatch")
						}
					}
				}
				if remoteRevoked {
					if _, err := os.Stat(filepath.Join(filepath.Dir(handoff.intent), "certificate-handoff-second.json")); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("revoked peer entered a second dispatch")
					}
					current := pairOwnerRead(t, owner, manager)
					disabled := pairOwnerChange(t, owner, manager, current, "pause", 200)
					resumed := pairOwnerChange(t, owner, manager, disabled, "enable", 200)
					if !resumed.Enabled || resumed.Handoff.Phase != "revoked" || handoff.probe() != remoteB {
						t.Fatal("local resume restored revoked remote authorization", resumed)
					}
				}
				orders, requests := counts()
				edge.stop()
				handoff.restart(remoteC)
				edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
				wait(8*time.Second, func() bool { return probe() == c && unrelated() })
				owner = pairOwnerHTTP(t, manager)
				wait(9*time.Second, func() bool {
					status := pairOwnerRead(t, owner, manager)
					return status.Phase == "completed" && status.Handoff != nil && status.Handoff.Phase == phase && handoff.probe() == remoteC
				})
				if n, q := counts(); n != orders || q != requests {
					t.Fatal("a completed rolling plan created or revisited an ACME order after restart")
				}
				if chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN"); chrome != "" {
					checkHandoffInChromium(t, ctx, chrome, manager, dir, phase)
				}
				if handoff.complete != nil && !replacePair {
					handoff.complete(remoteC)
				}
			}
			handoff.checkKey()
			t.Logf("owned %s: predecessor preserved on restart, dispatch fenced, receiver key unchanged", mode)
			return
		}
		if mode == "handoff-interrupted" {
			select {
			case <-handoff.interrupted:
			case <-time.After(5 * time.Second):
				t.Fatal("dispatch did not reach interruption after durable intent")
			}
			if _, err := os.Stat(handoff.intent); err != nil {
				t.Fatal("sender did not persist one-shot intent", err)
			}
			edge.stop()
			handoff.restart(receipt.Fingerprint)
			edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
			wait(7*time.Second, func() bool { return probe() == renewed })
			owner = pairOwnerHTTP(t, manager)
		}
		phase := "unconfirmed"
		delivered := mode == "handoff-live" || mode == "handoff-reply-lost"
		wantLeaf := receipt.Fingerprint
		if delivered {
			phase, wantLeaf = "live", renewed[0]
		}
		wait(10*time.Second, func() bool {
			status := pairOwnerRead(t, owner, manager)
			return status.Phase == "completed" && status.ActiveLeafSHA256 == renewed[0] &&
				status.Handoff != nil && (status.Handoff.Phase == phase ||
				status.Handoff.Phase == "refused" && strings.HasSuffix(mode, "expired") ||
				status.Handoff.Phase == "refused" && strings.HasSuffix(mode, "peer")) &&
				handoff.probe() == wantLeaf
		})
		// Let the restarted scheduler reconcile, not just the initial GET.
		n, posts := counts()
		if n != 2 {
			t.Fatal("expected exactly one renewal order after initial issuance", n)
		}
		check := func() {
			t.Helper()
			if got, after := counts(); got != n || after != posts || handoff.probe() != wantLeaf {
				t.Fatal("reconciliation retried ACME or changed the remote certificate", got, after)
			}
			if !delivered {
				if _, err := os.Stat(handoff.receipt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unauthorized or interrupted transfer entered receiver journal", err)
				}
			}
		}
		check()
		if mode == "handoff-interrupted" {
			time.Sleep(5500 * time.Millisecond)
			check()
		}
		if mode == "handoff-reply-lost" {
			select {
			case <-handoff.interrupted:
			default:
				t.Fatal("test did not cut the reply after staging the public chain")
			}
			edge.stop()
			edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
			wait(7*time.Second, func() bool { return probe() == renewed })
			owner = pairOwnerHTTP(t, manager)
			wait(6*time.Second, func() bool {
				status := pairOwnerRead(t, owner, manager)
				return status.Handoff != nil && status.Handoff.Phase == "live"
			})
			check()
		}
		if chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN"); chrome != "" && (mode == "handoff-live" || mode == "handoff-interrupted") {
			checkHandoffInChromium(t, ctx, chrome, manager, dir, phase)
			check()
		}
		handoff.checkKey()
		t.Logf("owned paired renewal %s: new live source, remote %s, one renewal order, receiver key unchanged", mode, phase)
		return
	}
	if mode == "profile-replaced" {
		temp := filepath.Join(dir, "same-profile.json")
		if os.WriteFile(temp, siteRaw, 0600) != nil || os.Rename(temp, site) != nil {
			t.Fatal("could not replace synthetic website profile")
		}
		wait(4*time.Second, stopped)
		if orders, _ := counts(); orders != 1 || probe() != oldPair || !unrelated() {
			t.Fatal("replaced profile changed sites or ordered a replacement")
		}
		return
	}
	if mapped {
		manager := "http://" + unrelatedBind
		consumer := startMappedWebsiteConsumer(t, mapDir, f.issuerRoots)
		mapOwner := pairOwnerHTTP(t, manager)
		checkMap := func(expected string) bool {
			state := pairOwnerRead(t, mapOwner, manager)
			return consumer() == expected && state.MappingPhase == "current"
		}
		wait(8*time.Second, func() bool { return checkMap(oldPair[0]) && probe() == oldPair && unrelated() })
		if mode == "mapped-lost-order" {
			wait(28*time.Second, stopped)
			if !checkMap(oldPair[0]) || probe() != oldPair || !unrelated() {
				t.Fatal("uncertain order changed published pair")
			}
			if n, _ := counts(); n != 2 {
				t.Fatal("unexpected issuance after lost order", n)
			}
			beforeOrders, beforePosts := counts()
			edge.stop()
			edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
			wait(8*time.Second, func() bool { return probe() == oldPair })
			mapOwner = pairOwnerHTTP(t, manager)
			wait(5*time.Second, func() bool { return checkMap(oldPair[0]) })
			time.Sleep(400 * time.Millisecond)
			if n, p := counts(); n != beforeOrders || p != beforePosts {
				t.Fatal("restart replayed the unknown renewal")
			}
			t.Log("uncertain renewal preserved previous mapped files and fresh TLS at both sites and independent consumer after restart")
			return
		}
		var second, third [2]string
		wait(28*time.Second, func() bool {
			second = probe()
			return second[0] != "" && second[0] == second[1] && second != oldPair && checkMap(second[0]) && unrelated()
		})
		var priorPointer []byte
		if mode == "mapped-refused" {
			var err error
			priorPointer, err = os.ReadFile(filepath.Join(mapDir, "current.json"))
			if err != nil || len(priorPointer) == 0 {
				t.Fatal("independent consumer did not receive its pinned pointer", err)
			}
			if err := os.Chmod(mapDir, 0500); err != nil {
				t.Fatal(err)
			}
		}
		wait(27*time.Second, func() bool {
			third = probe()
			return third[0] != "" && third[0] == third[1] && third != second && unrelated()
		})
		if mode == "mapped-refused" {
			wait(5*time.Second, func() bool { return pairOwnerRead(t, mapOwner, manager).MappingPhase == "refused" })
			if consumer() != second[0] {
				t.Fatal("pre-switch refusal did not preserve the previous matched pair")
			}
			if pointer, err := os.ReadFile(filepath.Join(mapDir, "current.json")); err != nil || !bytes.Equal(pointer, priorPointer) {
				t.Fatal("refused output changed the consumer's pointer bytes", err)
			}
			if _, err := os.Stat(filepath.Join(mapDir, "pair-"+third[0])); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused output left replacement files in the consumer directory", err)
			}
			if err := os.Chmod(mapDir, 0700); err != nil {
				t.Fatal(err)
			}
		} else {
			wait(5*time.Second, func() bool { return checkMap(third[0]) })
		}
		for _, leaf := range []string{oldPair[0], second[0]} {
			if _, err := tls.LoadX509KeyPair(filepath.Join(mapDir, "pair-"+leaf, "fullchain.pem"), filepath.Join(mapDir, "pair-"+leaf, "privkey.pem")); err != nil {
				t.Fatal("old immutable pair lost", err)
			}
		}
		orders, posts := counts()
		if orders != 3 {
			t.Fatal("expected original order plus two renewal windows", orders)
		}
		add, del, vals := d.readback()
		if add != 6 || del != 6 || !slices.Equal(vals, []string{"seed-unrelated"}) {
			t.Fatal("rolling website renewal exceeded exact TXT ownership", add, del, vals)
		}
		edge.stop()
		edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
		wait(8*time.Second, func() bool { return probe() == third && unrelated() })
		mapOwner = pairOwnerHTTP(t, manager)
		wait(5*time.Second, func() bool { return checkMap(third[0]) })
		assertClosedWildcard()
		time.Sleep(400 * time.Millisecond)
		if n, p := counts(); n != orders || p != posts {
			t.Fatal("mapping recovery created another order")
		}
		files, err := filepath.Glob(filepath.Join(mapDir, "pair-*"))
		if err != nil || len(files) != 3 {
			t.Fatal("restart added or lost an immutable pair", files, err)
		}
		t.Logf("%s: independent TLS consumer and both Happy routes verified across two renewal windows; previous mapping kept on known refusal, restart reconciled without new order", mode)
		return
	}

	final := oldPair
	if mode == "rotated" {
		wait(27*time.Second, func() bool {
			final = probe()
			return final[0] != "" && final[0] == final[1] && final != oldPair
		})
	} else {
		wait(27*time.Second, stopped)
		raw, err := os.ReadFile(active)
		if err != nil || !bytes.Equal(raw, old) || probe() != oldPair {
			t.Fatal("failed renewal did not leave both old site leaves and the active file unchanged")
		}
	}
	if !unrelated() {
		t.Fatal("paired-site renewal affected an unrelated Happy endpoint")
	}
	wantAdds, wantDeletes := 4, 4
	if mode == "lost-order" {
		wantAdds, wantDeletes = 2, 2
	} else if mode == "one-denied" {
		wantDeletes = 3
	}
	a, del, vals := d.readback()
	if a != wantAdds || del != wantDeletes || !slices.Contains(vals, "seed-unrelated") || len(vals) != 1+a-del {
		t.Fatalf("paired reverse proxy changed unrelated DNS records: %d %d %v", a, del, vals)
	}
	wantOrderCount, wantPosts := counts()
	if wantOrderCount != 2 {
		t.Fatal("expected only issuance plus one due order")
	}
	edge.stop()
	edge = startPairedWebsiteFixture(t, ctx, bin, dir, startArgs...)
	wait(7*time.Second, func() bool { return probe() == final })
	time.Sleep(250 * time.Millisecond)
	if orders, posts := counts(); orders != wantOrderCount || posts != wantPosts || !unrelated() {
		t.Fatal("restart replayed ACME or affected another listener")
	}
	t.Logf("paired native website qualification: %s; both route bytes, shared certificate and unrelated endpoint verified (shared listener: %t)", mode, shared)
}

type pairOwnerStatus struct {
	Binding          string
	Revision         uint64
	Enabled          bool
	Phase            string
	ActiveLeafSHA256 string
	MappingDirectory string
	MappingPhase     string
	Handoff          *struct {
		Label, Service, Phase string
		Renewals              int
	}
}

func pairOwnerHTTP(t *testing.T, base string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	unexpected := func(r *http.Response, e error, want int) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		if r.StatusCode != want {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1024))
			t.Fatalf("owner request: %d rather than %d: %s", r.StatusCode, want, b)
		}
	}
	r, e := c.Get(base + "/api/http/tls")
	unexpected(r, e, 401)
	r, e = c.Get(base + "/api/auth/mode")
	unexpected(r, e, 200)
	q, _ := http.NewRequest("POST", base+"/api/login", strings.NewReader(`{"username":"fixture-owner","password":"synthetic local native frontend fixture password"}`))
	q.Header.Set("Origin", base)
	q.Header.Set("Content-Type", "application/json")
	r, e = c.Do(q)
	unexpected(r, e, 200)
	return c
}
func pairOwnerRead(t *testing.T, c *http.Client, base string) pairOwnerStatus {
	t.Helper()
	r, e := c.Get(base + "/api/http/tls")
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	var v struct{ PairRenewal *pairOwnerStatus }
	if r.StatusCode != 200 || json.NewDecoder(r.Body).Decode(&v) != nil || v.PairRenewal == nil || len(v.PairRenewal.Binding) != 64 {
		t.Fatal("cannot read managed renewal state", r.StatusCode)
	}
	return *v.PairRenewal
}
func pairOwnerChange(t *testing.T, c *http.Client, base string, v pairOwnerStatus, action string, want int) pairOwnerStatus {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"binding": v.Binding, "revision": v.Revision, "action": action, "confirm": true, "confirmMapping": action == "enable" && v.MappingDirectory != "", "confirmHandoff": action == "enable" && v.Handoff != nil && v.Handoff.Phase != "revoked"})
	q, _ := http.NewRequest("POST", base+"/api/http/tls/pair-renewal", bytes.NewReader(b))
	q.Header.Set("Origin", base)
	q.Header.Set("Content-Type", "application/json")
	r, e := c.Do(q)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	if r.StatusCode != want {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1024))
		t.Fatalf("unexpected approval response: %d %s", r.StatusCode, raw)
	}
	var actual pairOwnerStatus
	if want == 200 && json.NewDecoder(r.Body).Decode(&actual) != nil {
		t.Fatal("invalid owner confirmation")
	}
	return actual
}

func startMappedWebsiteConsumer(t *testing.T, dir string, roots *x509.CertPool) func() string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != "owned.test" {
			return nil, errors.New("unrelated mapped SNI")
		}
		raw, err := os.ReadFile(filepath.Join(dir, "current.json"))
		var current struct {
			Version                int
			Host, LeafSHA256, Pair string
		}
		if err != nil || json.Unmarshal(raw, &current) != nil || current.Version != 1 || current.Host != "owned.test" || len(current.LeafSHA256) != 64 || current.Pair != "pair-"+current.LeafSHA256 {
			return nil, errors.New("unavailable mapping")
		}
		base := filepath.Join(dir, current.Pair)
		pair, err := tls.LoadX509KeyPair(filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem"))
		if err != nil || len(pair.Certificate) == 0 {
			return nil, errors.New("unavailable matched key")
		}
		hash := sha256.Sum256(pair.Certificate[0])
		if hex.EncodeToString(hash[:]) != current.LeafSHA256 {
			return nil, errors.New("mapping fingerprint mismatch")
		}
		return &pair, nil
	}}
	const response = "independent local mapped TLS consumer"
	h := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(out, response) })}
	go func() { _ = h.Serve(tls.NewListener(l, config)) }()
	t.Cleanup(func() { _ = h.Close(); _ = l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	host := "owned.test:" + port
	c := pairedWebsiteFixtureClient(t, l.Addr().String(), roots, host)
	return func() string { return pairedWebsiteObserve(c, "https://"+host+"/proof", response) }
}
